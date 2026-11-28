"""UTC timestamp helpers shared by every module."""

from __future__ import annotations

from datetime import datetime, timezone

UNKNOWN = "Unknown"
ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
DISPLAY_FORMAT = "%Y-%m-%d %H:%M"


def utcnow() -> datetime:
    """Return the current UTC time truncated to whole seconds."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def to_iso(moment: datetime) -> str:
    """Format a datetime as ``YYYY-MM-DDTHH:MM:SSZ`` in UTC."""
    return moment.astimezone(timezone.utc).strftime(ISO_FORMAT)


def from_iso(text: str) -> datetime:
    """Parse a timestamp produced by :func:`to_iso`."""
    return datetime.strptime(text, ISO_FORMAT).replace(tzinfo=timezone.utc)


def parse_timestamp(value: object) -> datetime | None:
    """Parse a timestamp from an external source, returning None if invalid.

    Naive values are interpreted as UTC. Fractional seconds are dropped.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).replace(microsecond=0)


def format_display(moment: datetime | None) -> str:
    """Human-readable UTC timestamp for the terminal, or ``Unknown``."""
    if moment is None:
        return UNKNOWN
    return moment.astimezone(timezone.utc).strftime(DISPLAY_FORMAT)
