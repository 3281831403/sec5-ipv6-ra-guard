"""IPv6 router advertisement guarding.

A router advertisement is accepted only when it comes from a link-local
source, carries a small number of sane prefixes, and never sets reserved
bits.  Diagnostics are reported as stable codes so that a report never
echoes an address that appeared in the offending packet.

Packet errors and their stable codes
------------------------------------
``ra:invalid-source``    source missing or not a valid IPv6 address
``ra:invalid-prefix``    a prefix entry is missing or malformed
``ra:unknown-option``    an option carries an unknown type
``ra:too-many-prefixes`` more than three prefixes in one advertisement

The four checks run in a fixed order: source, then prefixes, then options.
Only the stable code is placed in the exception message; packet content is
never echoed.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping

_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")
_DEFAULT_DESTINATION = "ff02::1"

_KNOWN_OPTION_TYPES = frozenset((1, 3, 5, 25))
_MAX_PREFIXES = 3

_DEFAULT_MIN_LENGTH = 32
_DEFAULT_MAX_LENGTH = 64
_DEFAULT_RATE_LIMIT = 3


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _fail(code):
    """Raise a ValueError whose message is only a stable diagnostic code."""
    raise ValueError(code)


def _as_mapping(value):
    return value if isinstance(value, Mapping) else {}


def _first(policy, keys, default=None):
    for key in keys:
        if key in policy:
            return policy[key]
    return default


def _as_int(value):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _address_text(text):
    """Strip an IPv6 zone suffix, keeping the bare address text."""
    if not isinstance(text, str):
        return None
    text = text.strip()
    if not text:
        return None
    if "%" in text:
        text = text.split("%", 1)[0]
    return text or None


# ---------------------------------------------------------------------------
# Address and network handling
# ---------------------------------------------------------------------------


def _parse_address(value):
    """Return an IPv6Address or ``None``; never echoes the input."""
    if isinstance(value, ipaddress.IPv6Address):
        return value
    if isinstance(value, ipaddress.IPv4Address):
        return None
    text = _address_text(value)
    if text is None:
        return None
    try:
        return ipaddress.IPv6Address(text)
    except ValueError:
        return None


def _parse_network(value):
    """Parse a policy entry: an address, ``addr/len`` text, or object."""
    if isinstance(value, ipaddress.IPv6Network):
        return value
    if isinstance(value, ipaddress.IPv6Address):
        return ipaddress.IPv6Network((int(value), 128), strict=False)
    if isinstance(value, ipaddress.IPv4Address):
        return None
    if isinstance(value, ipaddress.IPv4Network):
        return None
    text = _address_text(value)
    if text is None:
        return None
    try:
        if "/" in text:
            return ipaddress.IPv6Network(text, strict=False)
    except ValueError:
        return None
    address = _parse_address(text)
    if address is None:
        return None
    return ipaddress.IPv6Network((int(address), 128), strict=False)


def _policy_networks(policy, keys):
    """Collect normalized networks from the first matching policy key."""
    raw = _first(policy, keys, [])
    if raw is None:
        return []
    if isinstance(raw, (str, bytes, Mapping)) or isinstance(
        raw, (ipaddress.IPv6Address, ipaddress.IPv6Network)
    ):
        raw = [raw]
    if not isinstance(raw, (list, tuple, set, frozenset)):
        return []
    networks = []
    for item in raw:
        if isinstance(item, Mapping):
            item = _first(item, ("address", "source", "prefix", "network"))
        network = _parse_network(item)
        if network is not None:
            networks.append(network)
    return networks


def _matches(address, networks):
    return any(address in network for network in networks)


# ---------------------------------------------------------------------------
# Packet normalization
# ---------------------------------------------------------------------------


def _normalize_source(raw):
    address = _parse_address(raw)
    if address is None:
        _fail("ra:invalid-source")
    return address


def _normalize_destination(raw):
    if raw is not None:
        address = _parse_address(raw)
        if address is not None:
            return address
    # A missing or unusable destination falls back to the all-nodes group;
    # a destination is not one of the contract's invalid-packet causes.
    return ipaddress.IPv6Address(_DEFAULT_DESTINATION)


def _prefix_text(item):
    """Extract the ``addr/len`` text for one prefix entry."""
    if isinstance(item, str):
        return item.strip(), {}
    if not isinstance(item, Mapping):
        _fail("ra:invalid-prefix")
    text = item.get("prefix")
    if not isinstance(text, str):
        _fail("ra:invalid-prefix")
    return text.strip(), item


def _normalize_prefix(item):
    text, fields = _prefix_text(item)
    if not text or "/" not in text:
        _fail("ra:invalid-prefix")
    address_text, _, length_text = text.partition("/")
    if not address_text or not length_text or not length_text.isdigit():
        _fail("ra:invalid-prefix")
    length = int(length_text)
    if length > 128:
        _fail("ra:invalid-prefix")
    address = _parse_address(address_text)
    if address is None:
        _fail("ra:invalid-prefix")
    return {
        "prefix": address.compressed + "/" + str(length),
        "length": length,
        "on_link": bool(fields.get("on_link", False)),
        "autonomous": bool(fields.get("autonomous", False)),
    }


def _option_type(option):
    if isinstance(option, Mapping):
        return _first(option, ("type", "option_type", "kind"))
    if isinstance(option, bool):
        return None
    if isinstance(option, int):
        return option
    return None


def _normalize_option(option):
    kind = _option_type(option)
    if isinstance(kind, bool) or kind is None:
        _fail("ra:unknown-option")
    if isinstance(kind, str):
        if not kind.strip().isdigit():
            _fail("ra:unknown-option")
        kind = int(kind.strip())
    elif not isinstance(kind, int):
        _fail("ra:unknown-option")
    if kind not in _KNOWN_OPTION_TYPES:
        _fail("ra:unknown-option")
    if isinstance(option, Mapping):
        normalized = dict(option)
    else:
        normalized = {}
    normalized["type"] = kind
    return normalized


def _normalize_flags(raw):
    raw = _as_mapping(raw)
    reserved = _as_int(raw.get("reserved", 0))
    if reserved is None:
        reserved = 1 if raw.get("reserved") else 0
    return {
        "m": bool(raw.get("m", False)),
        "o": bool(raw.get("o", False)),
        "reserved": reserved,
    }


def parse_ra(packet):
    """Return the normalized form of one router advertisement.

    Validation follows the documented order: source, then prefixes, then
    options.  The first failure raises ``ValueError`` carrying its stable
    code and nothing else.
    """
    if not isinstance(packet, Mapping):
        _fail("ra:invalid-source")

    src = _normalize_source(packet.get("src"))
    dst = _normalize_destination(packet.get("dst"))

    raw_prefixes = packet.get("prefixes")
    if raw_prefixes is None:
        raw_prefixes = []
    if not isinstance(raw_prefixes, (list, tuple)):
        _fail("ra:invalid-prefix")
    if len(raw_prefixes) > _MAX_PREFIXES:
        _fail("ra:too-many-prefixes")
    prefixes = [_normalize_prefix(item) for item in raw_prefixes]

    raw_options = packet.get("options")
    if raw_options is None:
        raw_options = []
    if not isinstance(raw_options, (list, tuple)):
        _fail("ra:unknown-option")
    options = [_normalize_option(option) for option in raw_options]

    hop_limit = _as_int(packet.get("hop_limit", 255))
    router_lifetime = _as_int(packet.get("router_lifetime", 0))

    return {
        "src": src.compressed,
        "dst": dst.compressed,
        "hop_limit": 255 if hop_limit is None else hop_limit,
        "router_lifetime": 0 if router_lifetime is None else router_lifetime,
        "flags": _normalize_flags(packet.get("flags")),
        "prefixes": prefixes,
        "options": options,
    }


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------


def _rate_state(address, policy):
    """Resolve the observed count and limit for one source."""
    seen = None
    limit = None

    rate = _first(policy, ("rate", "rate_policy", "window", "rate_window"))
    if isinstance(rate, Mapping):
        seen = _first(rate, ("seen", "seen_count", "count", "observed"))
        limit = _first(
            rate,
            ("limit", "max", "max_advertisements", "max_count"),
        )
    elif rate is not None and _as_int(rate) is not None:
        limit = rate

    if seen is None:
        seen = _first(
            policy,
            (
                "seen",
                "seen_count",
                "seen_counts",
                "count",
                "counts",
                "advertisements",
                "observed",
                "advertisement_count",
            ),
        )
    if limit is None:
        limit = _first(
            policy,
            (
                "rate_limit",
                "limit",
                "max_advertisements",
                "max_per_window",
                "window_limit",
                "advertisement_limit",
                "max_count",
                "max",
            ),
        )

    if isinstance(seen, Mapping):
        seen = _per_source(seen, address)
    seen = _as_int(seen)
    if isinstance(limit, Mapping):
        limit = _per_source(limit, address)
    limit = _as_int(limit)
    if limit is None:
        limit = _DEFAULT_RATE_LIMIT
    if seen is None:
        return None, limit
    return seen, limit


def _per_source(value, address):
    if not isinstance(value, Mapping):
        return value
    for key in (address.compressed, address.exploded):
        if key in value:
            return value[key]
    for key, item in value.items():
        network = _parse_network(key)
        if network is not None and address in network:
            return item
    return None


def check_source(src, policy):
    """Return the sorted problems seen for one advertisement source."""
    policy = _as_mapping(policy)
    address = _parse_address(src)
    if address is None:
        return ["src:invalid"]

    problems = []

    trusted = _policy_networks(
        policy,
        (
            "trusted",
            "trusted_sources",
            "trusted_addresses",
            "allowed",
            "allowed_sources",
            "allow",
            "exempt",
            "exempt_sources",
        ),
    )
    if not _matches(address, trusted) and address not in _LINK_LOCAL:
        problems.append("src:not-link-local")

    blocked = _policy_networks(
        policy,
        (
            "blocked",
            "blocked_sources",
            "blocked_addresses",
            "blocklist",
            "blacklist",
            "denied",
            "deny",
        ),
    )
    if _matches(address, blocked):
        problems.append("src:blocked")

    seen, limit = _rate_state(address, policy)
    if seen is not None and seen >= limit:
        problems.append("src:rate")

    return sorted(problems)


def _prefix_fields(prefix):
    data = _as_mapping(prefix)
    length = _as_int(data.get("length"))
    if length is None and isinstance(data.get("prefix"), str):
        text = data["prefix"].strip()
        if "/" in text:
            address_text, _, length_text = text.partition("/")
            if address_text and length_text.isdigit():
                candidate = int(length_text)
                if candidate <= 128:
                    length = candidate
    return (
        length,
        bool(data.get("on_link", False)),
        bool(data.get("autonomous", False)),
    )


def check_prefix(prefix, policy):
    """Return the sorted problems seen for one advertised prefix."""
    policy = _as_mapping(policy)
    length, on_link, autonomous = _prefix_fields(prefix)

    min_length = _as_int(
        _first(
            policy,
            (
                "min_length",
                "min_prefix_length",
                "min_prefix_len",
                "prefix_min_length",
                "prefix_length_min",
                "prefix_min",
            ),
            _DEFAULT_MIN_LENGTH,
        )
    )
    if min_length is None:
        min_length = _DEFAULT_MIN_LENGTH
    max_length = _as_int(
        _first(
            policy,
            (
                "max_length",
                "max_prefix_length",
                "max_prefix_len",
                "prefix_max_length",
                "prefix_length_max",
                "prefix_max",
            ),
            _DEFAULT_MAX_LENGTH,
        )
    )
    if max_length is None:
        max_length = _DEFAULT_MAX_LENGTH

    require_on_link = bool(
        _first(
            policy,
            ("require_on_link", "require_onlink", "on_link", "onlink"),
            False,
        )
    )

    problems = []
    if length is not None:
        if length > max_length:
            problems.append("prefix:too-long")
        elif length < min_length:
            problems.append("prefix:too-short")
    if require_on_link and not on_link:
        problems.append("prefix:not-on-link")
    if autonomous and length != 64:
        problems.append("prefix:autonomous-length")
    return sorted(problems)


def check_flags(flags):
    """Return the sorted problems seen for the flag octet."""
    flags = _as_mapping(flags)
    reserved = _as_int(flags.get("reserved", 0))
    if reserved is None:
        reserved = 1 if flags.get("reserved") else 0

    problems = []
    if reserved != 0:
        problems.append("flags:reserved")
    if bool(flags.get("m", False)) and not bool(flags.get("o", False)):
        problems.append("flags:m-without-o")
    return sorted(problems)


# ---------------------------------------------------------------------------
# Batch checking
# ---------------------------------------------------------------------------


def _unpack_item(item):
    """Split one batch entry into its packet and its own policy."""
    if isinstance(item, Mapping) and "packet" in item:
        return item["packet"], item.get("policy")
    if isinstance(item, Mapping):
        return item, None
    if isinstance(item, (list, tuple)):
        if len(item) == 2:
            return item[0], item[1]
        if len(item) == 1:
            return item[0], None
    return item, None


def batch_check(items):
    """Check several advertisements, each with its own policy.

    Every entry is evaluated on its own packet and its own policy; nothing
    leaks from one entry to the next.  The result for one entry holds the
    sorted source, prefix and flag problem codes.
    """
    results = []
    for item in items or []:
        packet, policy = _unpack_item(item)
        advertisement = parse_ra(packet)
        entry_policy = _as_mapping(policy)

        prefix_problems = []
        for prefix in advertisement["prefixes"]:
            prefix_problems.extend(check_prefix(prefix, entry_policy))

        results.append(
            {
                "src": check_source(advertisement["src"], entry_policy),
                "prefixes": sorted(prefix_problems),
                "flags": check_flags(advertisement["flags"]),
            }
        )
    return results
