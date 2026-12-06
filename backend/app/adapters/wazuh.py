from typing import Any

from app.schemas.normalized_event import NormalizedEvent
from app.services.normalization_service import normalize_event


def map_wazuh_severity(level: Any) -> str:
    """Map Wazuh rule levels to normalized SOC severity."""
    try:
        rule_level = int(level)
    except (TypeError, ValueError):
        return "info"

    if rule_level >= 12:
        return "critical"
    if rule_level >= 7:
        return "high"
    if rule_level >= 4:
        return "medium"
    if rule_level >= 1:
        return "low"
    return "info"


def normalize_wazuh_event(
    raw_event: dict[str, Any],
) -> NormalizedEvent:
    """Convert a Wazuh alerts.json record into a normalized event."""
    if not isinstance(raw_event, dict):
        raise ValueError("Wazuh event must be a JSON object")

    rule = raw_event.get("rule") or {}
    agent = raw_event.get("agent") or {}
    data = raw_event.get("data") or {}

    if not isinstance(rule, dict):
        raise ValueError("Invalid Wazuh rule data")
    if not isinstance(agent, dict):
        raise ValueError("Invalid Wazuh agent data")
    if not isinstance(data, dict):
        raise ValueError("Invalid Wazuh event data")

    description = rule.get("description")
    if not isinstance(description, str) or not description.strip():
        description = "Wazuh security alert"

    rule_id = rule.get("id", "unknown")

    return normalize_event(
        source="wazuh",
        event_type=f"WAZUH_RULE_{rule_id}",
        severity=map_wazuh_severity(rule.get("level")),
        message=description.strip(),
        source_ip=data.get("srcip") or raw_event.get("srcip"),
        destination_ip=data.get("dstip") or raw_event.get("dstip"),
        hostname=agent.get("name") or raw_event.get("hostname"),
        timestamp=raw_event.get("timestamp"),
        raw_event=raw_event,
    )
