"""Public interface for the sec5-ipv6-ra-guard exercise."""

from .ra import (
    batch_check,
    check_flags,
    check_prefix,
    check_source,
    parse_ra,
)

__all__ = [
    "parse_ra",
    "check_source",
    "check_prefix",
    "check_flags",
    "batch_check",
]