from typing import Any

from app.schemas.normalized_event import NormalizedEvent


def normalize_event(
    source: str,
    event_type: str,
    severity: str,
    message: str,
    raw_event: dict[str, Any] | None = None,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    hostname: str | None = None,
    timestamp=None,
) -> NormalizedEvent:
    """Validate and convert incoming tool data into a common event format."""

    event_data = {
        "source": source,
        "event_type": event_type,
        "severity": severity,
        "message": message,
        "raw_event": raw_event or {},
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "hostname": hostname,
    }

    if timestamp is not None:
        event_data["timestamp"] = timestamp

    return NormalizedEvent(**event_data)
