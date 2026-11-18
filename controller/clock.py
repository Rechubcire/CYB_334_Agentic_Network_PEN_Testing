"""
controller/clock.py — one place for timestamps.  (Owner: R4)

Every time stored in the state or the log is timezone-aware UTC in ISO 8601
with milliseconds, so time-to-detect / time-to-respond are simple subtractions
and Snort's timestamps can be converted to the same form.
"""

from __future__ import annotations

from datetime import datetime, timezone


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    """e.g. '2026-11-30T18:20:05.123+00:00'"""
    return utc_now().isoformat(timespec="milliseconds")


def parse_iso(text: str) -> datetime:
    """Inverse of now_iso(). Naive strings are treated as UTC."""
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def seconds_between(earlier_iso: str, later_iso: str) -> float:
    return (parse_iso(later_iso) - parse_iso(earlier_iso)).total_seconds()


def make_run_id() -> str:
    """Run id from the local clock (matches what the presenters see on screen):
    'YYYY-MM-DDTHH-MM-SS' — safe in file names."""
    return datetime.now().strftime("%Y-%m-%dT%H-%M-%S")
