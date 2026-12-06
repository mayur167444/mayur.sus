
import re
from typing import Any

from app.schemas.normalized_event import NormalizedEvent
from app.services.normalization_service import normalize_event


LOGIN_CREDENTIAL_PATTERN = re.compile(
    r"(login attempt \[[^/\]]+/)[^\]]*(\])",
    re.IGNORECASE,
)


def sanitize_cowrie_data(value: Any) -> Any:
    """Recursively remove passwords and redact embedded login credentials."""

    if isinstance(value, dict):
        return {
            key: sanitize_cowrie_data(item)
            for key, item in value.items()
            if key.lower() != "password"
        }

    if isinstance(value, list):
        return [sanitize_cowrie_data(item) for item in value]

    if isinstance(value, str):
        return LOGIN_CREDENTIAL_PATTERN.sub(
            r"\1REDACTED\2",
            value,
        )

    return value


def normalize_cowrie_event(
    raw_event: dict[str, Any],
) -> NormalizedEvent:
    """Convert one Cowrie JSON log event into a sanitized NormalizedEvent."""

    if not isinstance(raw_event, dict):
        raise ValueError("Cowrie event must be a JSON object")

    event_id = raw_event.get("eventid")

    if not isinstance(event_id, str) or not event_id.strip():
        raise ValueError("Missing or invalid Cowrie eventid")

    event_id = event_id.strip()

    event_name = event_id.removeprefix("cowrie.")
    event_type = f"COWRIE_{event_name.upper().replace('.', '_')}"

    source_ip = raw_event.get("src_ip")
    destination_ip = raw_event.get("dst_ip")

    username = raw_event.get("username")
    input_data = raw_event.get("input")

    # Sanitize the complete event before database storage.
    safe_raw_event = sanitize_cowrie_data(raw_event)

    if event_id == "cowrie.login.failed":
        severity = "high"
        message = (
            f"Failed SSH login attempt for user: "
            f"{username or 'unknown'}"
        )

    elif event_id == "cowrie.login.success":
        severity = "high"
        message = (
            f"Successful SSH login for user: "
            f"{username or 'unknown'}"
        )

    elif event_id == "cowrie.command.input":
        severity = "medium"
        message = f"Command executed: {input_data or 'unknown'}"

    elif event_id == "cowrie.session.connect":
        severity = "low"
        message = "Honeypot session connection established"

    elif event_id == "cowrie.session.closed":
        severity = "info"
        message = "Honeypot session closed"

    else:
        severity = "info"
        message = f"Cowrie activity: {event_id}"

    return normalize_event(
        source="cowrie",
        event_type=event_type,
        severity=severity,
        message=message,
        source_ip=source_ip,
        destination_ip=destination_ip,
        hostname=raw_event.get("hostname"),
        timestamp=raw_event.get("timestamp"),
        raw_event=safe_raw_event,
    )
