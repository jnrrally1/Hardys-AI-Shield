"""Datetime helpers for validated, timezone-aware event timestamps."""

from datetime import datetime, timedelta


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
