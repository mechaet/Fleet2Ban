"""UTC timestamp helpers used by hub aggregation and agent TTL tracking."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_timestamp(value: Any) -> datetime | None:
    """Parse ISO-8601, unix seconds, or None (never expires / unspecified)."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.lower() in {"none", "null", "never", "-1"}:
        return None
    try:
        numeric = float(text)
    except ValueError:
        numeric = None
    if numeric is not None and text.replace(".", "", 1).isdigit():
        return datetime.fromtimestamp(numeric, tz=timezone.utc)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def is_expired(expires_at: datetime | None, now: datetime | None = None) -> bool:
    if expires_at is None:
        return False
    current = now or utcnow()
    return expires_at <= current


def later_expiry(left: datetime | None, right: datetime | None) -> datetime | None:
    """Return the later expiry; None (infinite) wins over any finite timestamp."""
    if left is None or right is None:
        return None
    return left if left >= right else right


def expiry_sort_key(expires_at: datetime | None) -> tuple[int, float]:
    """Sort key: finite expiries first (soonest first), infinite last."""
    if expires_at is None:
        return (1, 0.0)
    return (0, expires_at.timestamp())
