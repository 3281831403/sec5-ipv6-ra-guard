"""Public smoke tests for router advertisement guarding."""

from __future__ import annotations

import pytest

from raguard import batch_check, check_flags, check_prefix, check_source, parse_ra


def test_invalid_source_reports_a_stable_code() -> None:
    with pytest.raises(ValueError) as excinfo:
        parse_ra({"src": "not-an-address"})
    assert str(excinfo.value) == "ra:invalid-source"


def test_source_must_be_link_local() -> None:
    assert check_source("2001:db8::5", {}) == ["src:not-link-local"]
    assert check_source("fe80::5", {}) == []


def test_over_long_prefix_is_reported() -> None:
    prefix = {
        "prefix": "2001:db8::/80",
        "length": 80,
        "on_link": True,
        "autonomous": False,
    }
    assert check_prefix(prefix, {}) == ["prefix:too-long"]


def test_reserved_bits_are_rejected() -> None:
    assert check_flags({"m": False, "o": False, "reserved": 2}) == ["flags:reserved"]
    assert check_flags({"m": False, "o": False, "reserved": 0}) == []


def test_batch_items_use_their_own_policy() -> None:
    items = [
        ({"src": "fe80::1"}, {"blocked": ["fe80::1"]}),
        ({"src": "fe80::1"}, {"blocked": []}),
    ]
    assert batch_check(items) == [
        {"src": ["src:blocked"], "prefixes": [], "flags": []},
        {"src": [], "prefixes": [], "flags": []},
    ]