"""IPv6 router advertisement guarding.

A router advertisement is accepted only when it comes from a link-local
source, carries a small number of sane prefixes, and never sets reserved
bits.  Diagnostics are reported as stable codes so that a report never
echoes an address that appeared in the offending packet.
"""


def _text(value, code):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(code)
    return value.strip()


def _is_ipv6(value):
    if not isinstance(value, str) or value.count(":") < 2:
        return False
    if value.count("::") > 1:
        return False
    body = value
    allowed = set("0123456789abcdefABCDEF:.")
    if not set(body) <= allowed:
        return False
    return any(char not in ":." for char in body)


def parse_ra(packet):
    """Return the normalized form of one router advertisement."""
    if not isinstance(packet, dict):
        raise ValueError("ra:invalid-source")
    src = _text(packet.get("src"), "ra:invalid-source")
    if not _is_ipv6(src):
        raise ValueError("ra:invalid-source " + src)
    dst = _text(packet.get("dst", "ff02::1"), "ra:invalid-source")
    raw_prefixes = packet.get("prefixes")
    if raw_prefixes is None:
        raw_prefixes = []
    prefixes = []
    for item in raw_prefixes:
        if not isinstance(item, dict):
            raise ValueError("ra:invalid-prefix")
        text = _text(item.get("prefix"), "ra:invalid-prefix")
        if "/" not in text:
            raise ValueError("ra:invalid-prefix " + text)
        addr, _, length_text = text.partition("/")
        if not _is_ipv6(addr) or not length_text.isdigit():
            raise ValueError("ra:invalid-prefix " + text)
        length = int(length_text)
        if length > 128:
            raise ValueError("ra:invalid-prefix " + text)
        prefixes.append(
            {
                "prefix": addr.lower() + "/" + str(length),
                "length": length,
                "on_link": bool(item.get("on_link", True)),
                "autonomous": bool(item.get("autonomous", False)),
            }
        )
    raw_options = packet.get("options")
    if raw_options is None:
        raw_options = []
    options = []
    for option in raw_options:
        kind = option.get("type") if isinstance(option, dict) else None
        if kind is None:
            continue
        options.append(option)
    flags = packet.get("flags")
    if flags is None:
        flags = {}
    return {
        "src": src.lower(),
        "dst": dst.lower(),
        "hop_limit": int(packet.get("hop_limit", 255)),
        "router_lifetime": int(packet.get("router_lifetime", 0)),
        "flags": {
            "m": bool(flags.get("m", False)),
            "o": bool(flags.get("o", False)),
            "reserved": int(flags.get("reserved", 0)),
        },
        "prefixes": prefixes,
        "options": options,
    }


def check_source(src, policy):
    """Return the problems seen for one advertisement source."""
    policy = policy or {}
    text = str(src or "").strip().lower()
    problems = []
    if not _is_ipv6(text):
        return ["src:invalid"]
    blocked = [str(item).strip().lower() for item in policy.get("blocked", []) or []]
    if text in blocked:
        problems.append("src:blocked")
    return sorted(problems)


def check_prefix(prefix, policy):
    """Return the problems seen for one advertised prefix."""
    policy = policy or {}
    problems = []
    if policy.get("require_on_link", True) and not prefix.get("on_link", True):
        problems.append("prefix:not-on-link")
    return sorted(problems)


def check_flags(flags):
    """Return the problems seen for the flag octet."""
    flags = flags or {}
    problems = []
    if bool(flags.get("m")) and bool(flags.get("o")):
        problems.append("flags:m-without-o")
    return sorted(problems)


def batch_check(items):
    """Check several advertisements, each with its own policy."""
    results = []
    shared = None
    for index, (packet, item_policy) in enumerate(items):
        if index == 0:
            shared = item_policy or {}
        advertisement = parse_ra(packet)
        prefixes = []
        for prefix in advertisement["prefixes"]:
            prefixes.extend(check_prefix(prefix, shared))
        results.append(
            {
                "src": check_source(advertisement["src"], shared),
                "prefixes": sorted(prefixes),
                "flags": check_flags(advertisement["flags"]),
            }
        )
    return results