import pytest

from app.adapters.wazuh import (
    map_wazuh_severity,
    normalize_wazuh_event,
)
from app.schemas.normalized_event import NormalizedEvent


def sample_wazuh_event():
    return {
        "timestamp": "2026-12-01T08:00:00Z",
        "rule": {
            "id": "5710",
            "level": 10,
            "description": "Multiple failed SSH login attempts",
        },
        "agent": {
            "name": "lab-server",
        },
        "data": {
            "srcip": "192.168.1.100",
            "dstip": "192.168.1.10",
        },
    }


def test_normalize_wazuh_event():
    raw_event = sample_wazuh_event()
    event = normalize_wazuh_event(raw_event)

    assert isinstance(event, NormalizedEvent)
    assert event.source == "wazuh"
    assert event.event_type == "WAZUH_RULE_5710"
    assert event.severity == "high"
    assert event.message == "Multiple failed SSH login attempts"
    assert event.source_ip == "192.168.1.100"
    assert event.destination_ip == "192.168.1.10"
    assert event.hostname == "lab-server"
    assert event.raw_event == raw_event


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (0, "info"),
        (3, "low"),
        (4, "medium"),
        (6, "medium"),
        (7, "high"),
        (11, "high"),
        (12, "critical"),
        (15, "critical"),
        (None, "info"),
        ("invalid", "info"),
    ],
)
def test_map_wazuh_severity(level, expected):
    assert map_wazuh_severity(level) == expected


def test_missing_rule_description_uses_fallback():
    raw_event = sample_wazuh_event()
    raw_event["rule"].pop("description")

    event = normalize_wazuh_event(raw_event)

    assert event.message == "Wazuh security alert"


def test_reject_non_object_event():
    with pytest.raises(ValueError):
        normalize_wazuh_event("invalid")


def test_reject_invalid_rule_structure():
    raw_event = sample_wazuh_event()
    raw_event["rule"] = "invalid"

    with pytest.raises(ValueError):
        normalize_wazuh_event(raw_event)


def test_reject_invalid_source_ip():
    raw_event = sample_wazuh_event()
    raw_event["data"]["srcip"] = "999.999.999.999"

    with pytest.raises(ValueError):
        normalize_wazuh_event(raw_event)


def test_normalize_event_without_optional_fields():
    raw_event = {
        "rule": {
            "id": "1000",
            "level": 3,
            "description": "Test alert",
        },
    }

    event = normalize_wazuh_event(raw_event)

    assert event.source == "wazuh"
    assert event.severity == "low"
    assert event.source_ip is None
    assert event.destination_ip is None
    assert event.hostname is None
