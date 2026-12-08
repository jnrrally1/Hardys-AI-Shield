"""Datetime helpers for validated, timezone-aware event timestamps."""

from datetime import datetime, timedelta, timezone


def format_utc_timestamp(value: datetime) -> str:
    """Format an aware datetime as canonical UTC, including years below 1000."""
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("A timezone-aware datetime is required")
    utc_value = value.astimezone(timezone.utc)
    return (
        f"{utc_value.year:04d}-{utc_value.month:02d}-{utc_value.day:02d}"
        f"T{utc_value.hour:02d}:{utc_value.minute:02d}:{utc_value.second:02d}Z"
    )


def subtract_window_clamped(endpoint: datetime, seconds: int) -> datetime:
    """Return an inclusive lower bound, clamped at the representable minimum.

    Every application timestamp is canonical UTC. If subtracting a positive
    window would precede datetime's minimum, the mathematical window includes
    every representable timestamp, so datetime.min with the endpoint timezone
    is the exact comparison boundary. This value is used only for comparisons;
    it is never emitted as an event or alert timestamp.
    """
    window = timedelta(seconds=seconds)
    try:
        return endpoint - window
    except OverflowError:
        return datetime.min.replace(tzinfo=endpoint.tzinfo)
