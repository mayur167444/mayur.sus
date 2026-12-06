
import ipaddress
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


EventSource = Literal[
    "wazuh",
    "suricata",
    "osquery",
    "cowrie",
    "yara",
    "clamav",
    "manual"
]

EventSeverity = Literal[
    "info",
    "low",
    "medium",
    "high",
    "critical"
]


class EventCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: EventSource
    event_type: str = Field(min_length=1, max_length=100)
    severity: EventSeverity
    message: str = Field(min_length=1, max_length=2000)

    source_ip: str | None = Field(default=None, max_length=45)
    destination_ip: str | None = Field(default=None, max_length=45)

    hostname: str | None = Field(default=None, max_length=255)

    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    raw_event: dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_type", "message")
    @classmethod
    def validate_required_text(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("This field cannot be empty")

        return value

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_addresses(cls, value: str | None) -> str | None:
        if value is None:
            return None

        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError as error:
            raise ValueError("Invalid IP address") from error

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None

        value = value.strip()

        if not value:
            raise ValueError("Hostname cannot be empty")

        return value


class EventResponse(EventCreate):
    id: int
