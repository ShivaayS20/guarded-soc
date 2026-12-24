"""Helpers shared by every parser."""

from datetime import UTC, datetime
from ipaddress import ip_address


class RejectedEvent(Exception):
    """The record cannot be stored. The message is the reason code."""


def clean(value: object) -> str | None:
    """Return a stripped string, or None for the ways logs write "no value"."""
    if value is None:
        return None
    text = str(value).strip()
    return None if text in ("", "-") else text


def parse_timestamp(value: object) -> datetime:
    """Parse an ISO timestamp. The result has a time zone only if the text did."""
    text = clean(value)
    if text is None:
        raise RejectedEvent("missing_field:timestamp")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        raise RejectedEvent("invalid_timestamp") from None


def to_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        raise RejectedEvent("ambiguous_timezone")
    try:
        return moment.astimezone(UTC)
    except OverflowError:
        raise RejectedEvent("invalid_timestamp") from None


def clean_ip(value: object) -> str | None:
    """Write an address in one standard form; None for "any address" or non-addresses."""
    text = clean(value)
    if text is None:
        return None
    try:
        address = ip_address(text)
    except ValueError:
        return None
    address = getattr(address, "ipv4_mapped", None) or address
    return None if address.is_unspecified else str(address)


def clean_int(value: object) -> int | None:
    """Parse a decimal or 0x-prefixed number, as Windows logs use both."""
    text = clean(value)
    if text is None:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None
