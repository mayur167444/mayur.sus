from typing import Any
from datetime import datetime, timezone

from app.schemas.normalized_event import NormalizedEvent
from app.services.normalization_service import normalize_event


def parse_osquery_timestamp(value: Any):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Invalid osquery calendarTime")
    try:
        parsed = datetime.strptime(" ".join(value.split()), "%a %b %d %H:%M:%S %Y %Z")
        return parsed.replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise ValueError("Invalid osquery calendarTime format") from error


def normalize_osquery_event(
    raw_event: dict[str, Any],
) -> NormalizedEvent:
    """Convert an osquery result into a normalized SOC event."""

    if not isinstance(raw_event, dict):
        raise ValueError("osquery event must be a JSON object")

    if not raw_event:
        raise ValueError("osquery event cannot be empty")

    action = raw_event.get("action", "snapshot")
    name = raw_event.get("name", "system")
    host = raw_event.get("hostIdentifier") or raw_event.get("hostname")

    if not isinstance(action, str) or not action.strip():
        action = "snapshot"

    if not isinstance(name, str) or not name.strip():
        name = "system"

    severity = "info"

    if action.lower() in {"added", "removed", "deleted"}:
        severity = "medium"

    return normalize_event(
        source="osquery",
        event_type=f"OSQUERY_{name.upper()}",
        severity=severity,
        message=f"osquery {name} event: {action}",
        hostname=host,
        timestamp=parse_osquery_timestamp(raw_event.get("calendarTime")),
        raw_event=raw_event,
    )
