
import pytest

from app.adapters.suricata import (
    map_suricata_severity,
    normalize_suricata_event,
)
from app.schemas.normalized_event import NormalizedEvent


def test_normalize_suricata_alert():
    raw_event = {
        "timestamp": "2026-11-28T10:00:00Z",
        "event_type": "alert",
        "src_ip": "192.168.1.100",
        "dest_ip": "192.168.1.200",
        "alert": {
            "signature": "Test network alert",
            "severity": 1,
        },
    }

    event = normalize_suricata_event(raw_event)

    assert isinstance(event, NormalizedEvent)
    assert event.source == "suricata"
    assert event.event_type == "SURICATA_ALERT"
    assert event.severity == "high"
    assert event.message == "Test network alert"
    assert event.source_ip == "192.168.1.100"
    assert event.destination_ip == "192.168.1.200"
    assert event.raw_event == raw_event


def test_normalize_suricata_non_alert_event():
    raw_event = {
        "event_type": "dns",
        "src_ip": "192.168.1.100",
        "dest_ip": "8.8.8.8",
    }

    event = normalize_suricata_event(raw_event)

    assert event.event_type == "SURICATA_DNS"
    assert event.severity == "info"
    assert event.message == "Suricata dns event"


@pytest.mark.parametrize(
    ("priority", "expected"),
    [
        (1, "high"),
        (2, "medium"),
        (3, "low"),
        (4, "info"),
        (None, "info"),
        ("invalid", "info"),
    ],
)
def test_map_suricata_severity(priority, expected):
    assert map_suricata_severity({"severity": priority}) == expected


def test_reject_missing_event_type():
    with pytest.raises(ValueError):
        normalize_suricata_event({
            "src_ip": "192.168.1.100",
        })


def test_reject_non_object_event():
    with pytest.raises(ValueError):
        normalize_suricata_event("invalid")


def test_handle_invalid_alert_structure():
    raw_event = {
        "event_type": "alert",
        "alert": "invalid",
    }

    event = normalize_suricata_event(raw_event)

    assert event.severity == "info"
    assert event.message == "Suricata alert event"

def test_normalize_suricata_event_with_hostname():
    raw_event = {
        "event_type": "alert",
        "src_ip": "192.168.1.100",
        "dest_ip": "192.168.1.200",
        "hostname": "lab-machine",
        "alert": {
            "signature": "Hostname test",
            "severity": 1,
        },
    }

    event = normalize_suricata_event(raw_event)

    assert event.hostname == "lab-machine"


def test_reject_invalid_suricata_source_ip():
    raw_event = {
        "event_type": "alert",
        "src_ip": "999.999.999.999",
        "alert": {
            "signature": "Invalid source IP",
            "severity": 1,
        },
    }

    with pytest.raises(ValueError):
        normalize_suricata_event(raw_event)


def test_reject_invalid_suricata_timestamp():
    raw_event = {
        "event_type": "alert",
        "timestamp": "not-a-valid-timestamp",
    }

    with pytest.raises(ValueError):
        normalize_suricata_event(raw_event)


def test_reject_empty_suricata_hostname():
    raw_event = {
        "event_type": "alert",
        "hostname": "   ",
    }

    with pytest.raises(ValueError):
        normalize_suricata_event(raw_event)
