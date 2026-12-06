
import ipaddress
from datetime import datetime
from typing import Any

from app.schemas.normalized_event import NormalizedEvent
from app.services.normalization_service import normalize_event


def extract_ip(address: Any) -> str | None:
    """Extract an IP address from Snort address:port format."""

    if not isinstance(address, str):
        return None

    host, separator, _port = address.rpartition(":")

    if not separator:
        host = address

    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return None


def parse_snort_timestamp(value: Any) -> datetime | None:
    """Parse Snort timestamp into a datetime object."""

    if not isinstance(value, str):
        return None

    current_year = datetime.now().year

    formats = [
        (f"{current_year}/{value}", "%Y/%m/%d-%H:%M:%S.%f"),
        (f"{current_year}/{value}", "%Y/%m/%d-%H:%M:%S"),
    ]

    for timestamp_value, date_format in formats:
        try:
            return datetime.strptime(timestamp_value, date_format)
        except ValueError:
            continue

    return None


def normalize_snort_event(
    raw_event: dict[str, Any],
) -> NormalizedEvent:
    """Convert one Snort alert JSON record into a NormalizedEvent."""

    if not isinstance(raw_event, dict):
        raise ValueError("Snort event must be a JSON object")

    rule = raw_event.get("rule")

    if not isinstance(rule, str) or not rule.strip():
        raise ValueError("Missing or invalid Snort rule")

    protocol = raw_event.get("proto", "UNKNOWN")
    if not isinstance(protocol, str):
        protocol = "UNKNOWN"

    action = raw_event.get("action", "unknown")

    message = (
        f"Snort detected {protocol.upper()} traffic "
        f"(rule: {rule}, action: {action})"
    )

    return normalize_event(
        source="snort",
        event_type=f"SNORT_{protocol.upper()}",
        severity="medium",
        message=message,
        source_ip=extract_ip(raw_event.get("src_ap")),
        destination_ip=extract_ip(raw_event.get("dst_ap")),
        timestamp=parse_snort_timestamp(raw_event.get("timestamp")),
        raw_event=raw_event,
    )
