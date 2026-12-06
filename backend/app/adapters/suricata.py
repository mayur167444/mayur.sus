
from typing import Any

from app.schemas.normalized_event import NormalizedEvent
from app.services.normalization_service import normalize_event


def map_suricata_severity(alert: dict[str, Any]) -> str:
    """Convert Suricata alert priority into common severity levels."""

    priority = alert.get("severity")

    severity_mapping = {
        1: "high",
        2: "medium",
        3: "low",
    }

    try:
        priority = int(priority)
    except (TypeError, ValueError):
        return "info"

    return severity_mapping.get(priority, "info")


def normalize_suricata_event(
    raw_event: dict[str, Any],
) -> NormalizedEvent:
    """Convert one Suricata EVE JSON event into a NormalizedEvent."""

    if not isinstance(raw_event, dict):
        raise ValueError("Suricata event must be a JSON object")

    eve_type = raw_event.get("event_type")

    if not isinstance(eve_type, str) or not eve_type.strip():
        raise ValueError("Missing or invalid Suricata event_type")

    eve_type = eve_type.strip().lower()

    alert = raw_event.get("alert", {})
    if not isinstance(alert, dict):
        alert = {}

    severity = (
        map_suricata_severity(alert)
        if eve_type == "alert"
        else "info"
    )

    message = alert.get("signature")

    if not isinstance(message, str) or not message.strip():
        message = f"Suricata {eve_type} event"

    hostname = raw_event.get("hostname")

    return normalize_event(
        source="suricata",
        event_type=f"SURICATA_{eve_type.upper()}",
        severity=severity,
        message=message,
        source_ip=raw_event.get("src_ip"),
        destination_ip=raw_event.get("dest_ip"),
        hostname=hostname,
        timestamp=raw_event.get("timestamp"),
        raw_event=raw_event,
    )
