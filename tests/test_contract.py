"""Contract tests derived from the README for router advertisement guarding."""

from __future__ import annotations

import pytest

from raguard import batch_check, check_flags, check_prefix, check_source, parse_ra


# --- normalization -------------------------------------------------------


def test_normalize_lowercases_source_and_destination():
    out = parse_ra(
        {"src": "FE80::0001", "dst": "FF02::0001", "prefixes": [], "options": []}
    )
    assert out["src"] == "fe80::1"
    assert out["dst"] == "ff02::1"


def test_normalize_prefix_text_and_length():
    out = parse_ra(
        {
            "src": "fe80::1",
            "prefixes": [
                {"prefix": "2001:DB8::/64", "on_link": True, "autonomous": True}
            ],
        }
    )
    assert out["prefixes"][0]["prefix"] == "2001:db8::/64"
    assert out["prefixes"][0]["length"] == 64
    assert out["prefixes"][0]["on_link"] is True
    assert out["prefixes"][0]["autonomous"] is True


def test_normalize_flags_split():
    out = parse_ra({"src": "fe80::1", "flags": {"m": True, "o": False, "reserved": 3}})
    assert out["flags"] == {"m": True, "o": False, "reserved": 3}


def test_normalize_options_keep_original_order():
    options = [{"type": 5, "x": 1}, {"type": 1}, {"type": 25}, {"type": 3}]
    out = parse_ra({"src": "fe80::1", "options": options})
    assert [o["type"] for o in out["options"]] == [5, 1, 25, 3]


# --- invalid packets: stable codes, no echoing ---------------------------


def test_missing_source_is_invalid_source():
    with pytest.raises(ValueError) as excinfo:
        parse_ra({"prefixes": []})
    assert str(excinfo.value) == "ra:invalid-source"


def test_bad_source_does_not_echo_address():
    with pytest.raises(ValueError) as excinfo:
        parse_ra({"src": "2001:db8::zz"})
    assert str(excinfo.value) == "ra:invalid-source"
    assert "2001" not in str(excinfo.value)


def test_bad_prefix_does_not_echo_prefix():
    with pytest.raises(ValueError) as excinfo:
        parse_ra({"src": "fe80::1", "prefixes": [{"prefix": "2001:db8::/999"}]})
    assert str(excinfo.value) == "ra:invalid-prefix"
    assert "2001" not in str(excinfo.value)


def test_unknown_option_type_does_not_echo_content():
    with pytest.raises(ValueError) as excinfo:
        parse_ra({"src": "fe80::1", "options": [{"type": 9, "raw": "2001:db8::9"}]})
    assert "2001" not in str(excinfo.value)
    assert str(excinfo.value).startswith("ra:")


def test_too_many_prefixes_is_invalid():
    prefixes = [{"prefix": "2001:db8::/64"} for _ in range(4)]
    with pytest.raises(ValueError) as excinfo:
        parse_ra({"src": "fe80::1", "prefixes": prefixes})
    assert str(excinfo.value).startswith("ra:")


def test_three_prefixes_allowed():
    prefixes = [{"prefix": "2001:db8::/64"} for _ in range(3)]
    out = parse_ra({"src": "fe80::1", "prefixes": prefixes})
    assert len(out["prefixes"]) == 3


def test_check_order_source_before_prefix_before_option():
    packet = {
        "src": "bad",
        "prefixes": [{"prefix": "bad"}],
        "options": [{"type": 99}],
    }
    with pytest.raises(ValueError) as excinfo:
        parse_ra(packet)
    assert str(excinfo.value) == "ra:invalid-source"

    packet = {
        "src": "fe80::1",
        "prefixes": [{"prefix": "bad"}],
        "options": [{"type": 99}],
    }
    with pytest.raises(ValueError) as excinfo:
        parse_ra(packet)
    assert str(excinfo.value) == "ra:invalid-prefix"


# --- source checks -------------------------------------------------------


def test_default_requires_link_local():
    assert check_source("2001:db8::5", {}) == ["src:not-link-local"]
    assert check_source("fe80::5", {}) == []
    assert check_source("febf::1", {}) == []


def test_trusted_exempt_from_link_local():
    assert check_source("2001:db8::5", {"trusted": ["2001:db8::5"]}) == []
    assert check_source("2001:db8::5", {"trusted": ["2001:db8::/64"]}) == []


def test_trusted_still_blocked_and_rate_limited():
    policy = {"trusted": ["2001:db8::5"], "blocked": ["2001:db8::5"]}
    assert check_source("2001:db8::5", policy) == ["src:blocked"]


def test_blocklist_compared_after_normalization():
    policy = {"blocked": ["FE80:0:0:0:0:0:0:1"]}
    assert check_source("fe80::1", policy) == ["src:blocked"]
    assert check_source("FE80::0001", policy) == ["src:blocked"]


def test_rate_default_limit_three():
    assert check_source("fe80::1", {"seen": 2}) == []
    assert check_source("fe80::1", {"seen": 3}) == ["src:rate"]
    assert check_source("fe80::1", {"seen": 4}) == ["src:rate"]


def test_rate_explicit_limit():
    assert check_source("fe80::1", {"seen": 5, "limit": 5}) == ["src:rate"]
    assert check_source("fe80::1", {"seen": 4, "limit": 5}) == []


def test_rate_per_source_mapping():
    policy = {"seen": {"fe80::1": 3, "fe80::2": 0}}
    assert check_source("fe80::1", policy) == ["src:rate"]
    assert check_source("fe80::2", policy) == []


def test_source_problems_sorted():
    policy = {"blocked": ["2001:db8::5"]}
    assert check_source("2001:db8::5", policy) == ["src:blocked", "src:not-link-local"]


# --- prefix checks -------------------------------------------------------


def _prefix(text, length, on_link=False, autonomous=False):
    return {
        "prefix": text,
        "length": length,
        "on_link": on_link,
        "autonomous": autonomous,
    }


def test_prefix_length_bounds_default():
    assert check_prefix(_prefix("2001:db8::/24", 24), {}) == ["prefix:too-short"]
    assert check_prefix(_prefix("2001:db8::/32", 32), {}) == []
    assert check_prefix(_prefix("2001:db8::/64", 64), {}) == []
    assert check_prefix(_prefix("2001:db8::/65", 65), {}) == ["prefix:too-long"]
    assert check_prefix(_prefix("2001:db8::/80", 80), {}) == ["prefix:too-long"]


def test_prefix_length_policy_bounds():
    policy = {"min_length": 48, "max_length": 56}
    assert check_prefix(_prefix("2001:db8::/40", 40), policy) == ["prefix:too-short"]
    assert check_prefix(_prefix("2001:db8::/48", 48), policy) == []
    assert check_prefix(_prefix("2001:db8::/56", 56), policy) == []
    assert check_prefix(_prefix("2001:db8::/60", 60), policy) == ["prefix:too-long"]


def test_require_on_link():
    prefix = _prefix("2001:db8::/64", 64, on_link=False)
    assert check_prefix(prefix, {"require_on_link": True}) == ["prefix:not-on-link"]
    assert check_prefix(prefix, {}) == []
    on_link = _prefix("2001:db8::/64", 64, on_link=True)
    assert check_prefix(on_link, {"require_on_link": True}) == []


def test_autonomous_length_must_be_64():
    assert check_prefix(_prefix("2001:db8::/64", 64, autonomous=True), {}) == []
    assert check_prefix(_prefix("2001:db8::/48", 48, autonomous=True), {}) == [
        "prefix:autonomous-length"
    ]


# --- flag checks ---------------------------------------------------------


def test_reserved_bits():
    assert check_flags({"m": False, "o": False, "reserved": 0}) == []
    assert check_flags({"m": False, "o": False, "reserved": 1}) == ["flags:reserved"]


def test_m_without_o():
    assert check_flags({"m": True, "o": False, "reserved": 0}) == ["flags:m-without-o"]
    assert check_flags({"m": True, "o": True, "reserved": 0}) == []
    assert check_flags({"m": False, "o": True, "reserved": 0}) == []


def test_flag_problems_sorted():
    assert check_flags({"m": True, "o": False, "reserved": 2}) == [
        "flags:m-without-o",
        "flags:reserved",
    ]


# --- invariants ----------------------------------------------------------


def test_repeatable_and_prefix_order_independent():
    a = _prefix("2001:db8::/80", 80)
    b = _prefix("2001:db8:1::/24", 24)
    p1 = {"src": "fe80::1", "prefixes": [a, b]}
    p2 = {"src": "fe80::1", "prefixes": [b, a]}
    r1 = batch_check([(p1, {})])
    r2 = batch_check([(p1, {})])
    r3 = batch_check([(p2, {})])
    assert r1 == r2
    assert r1[0]["prefixes"] == r3[0]["prefixes"]


def test_batch_matches_individual_calls():
    packet = {
        "src": "2001:db8::5",
        "prefixes": [{"prefix": "2001:db8::/80", "length": 80}],
        "flags": {"m": True, "o": False, "reserved": 2},
    }
    policy = {"blocked": ["2001:db8::5"], "require_on_link": True}
    normalized = parse_ra(packet)
    expected = {
        "src": check_source(normalized["src"], policy),
        "prefixes": sorted(
            p
            for prefix in normalized["prefixes"]
            for p in check_prefix(prefix, policy)
        ),
        "flags": check_flags(normalized["flags"]),
    }
    assert batch_check([(packet, policy)]) == [expected]


def test_batch_policies_do_not_leak():
    items = [
        ({"src": "fe80::1"}, {"blocked": ["fe80::1"]}),
        ({"src": "fe80::1"}, {"blocked": []}),
        ({"src": "fe80::1"}, None),
    ]
    assert batch_check(items) == [
        {"src": ["src:blocked"], "prefixes": [], "flags": []},
        {"src": [], "prefixes": [], "flags": []},
        {"src": [], "prefixes": [], "flags": []},
    ]


def test_batch_empty():
    assert batch_check([]) == []


def test_codes_never_contain_packet_addresses():
    packet = {
        "src": "2001:db8:dead:beef::5",
        "prefixes": [{"prefix": "2001:db8:dead:beef::/80", "length": 80}],
        "flags": {"m": True, "o": False, "reserved": 8},
    }
    result = batch_check([(packet, {})])
    text = repr(result)
    assert "dead" not in text
    assert "2001" not in text
