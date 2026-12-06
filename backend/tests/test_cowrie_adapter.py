
import pytest

from app.adapters.cowrie import normalize_cowrie_event
from app.schemas.normalized_event import NormalizedEvent


def test_normalize_failed_login():
    raw_event = {
        "timestamp": "2026-11-29T10:00:00Z",
        "eventid": "cowrie.login.failed",
        "src_ip": "192.168.1.100",
        "dst_ip": "192.168.1.20",
        "username": "root",
        "password": "test123",
        "session": "test-session-1",
    }

    event = normalize_cowrie_event(raw_event)

    assert isinstance(event, NormalizedEvent)
    assert event.source == "cowrie"
    assert event.event_type == "COWRIE_LOGIN_FAILED"
    assert event.severity == "high"
    assert event.source_ip == "192.168.1.100"
    assert event.destination_ip == "192.168.1.20"

    # Password must never be stored in the normalized raw event.
    assert "password" not in event.raw_event
    assert event.raw_event["username"] == "root"

    # Original input must remain unchanged.
    assert raw_event["password"] == "test123"


def test_normalize_successful_login():
    event = normalize_cowrie_event({
        "eventid": "cowrie.login.success",
        "src_ip": "192.168.1.100",
        "username": "admin",
    })

    assert event.severity == "high"
    assert "Successful SSH login" in event.message


def test_normalize_command_input():
    event = normalize_cowrie_event({
        "eventid": "cowrie.command.input",
        "input": "whoami",
    })

    assert event.severity == "medium"
    assert "whoami" in event.message


def test_normalize_session_connect():
    event = normalize_cowrie_event({
        "eventid": "cowrie.session.connect",
    })

    assert event.severity == "low"


def test_normalize_session_closed():
    event = normalize_cowrie_event({
        "eventid": "cowrie.session.closed",
    })

    assert event.severity == "info"


def test_normalize_unknown_event():
    event = normalize_cowrie_event({
        "eventid": "cowrie.client.version",
    })

    assert event.severity == "info"


def test_reject_missing_eventid():
    with pytest.raises(ValueError):
        normalize_cowrie_event({
            "src_ip": "192.168.1.100",
        })


def test_reject_non_object_event():
    with pytest.raises(ValueError):
        normalize_cowrie_event("invalid")


def test_reject_invalid_source_ip():
    with pytest.raises(ValueError):
        normalize_cowrie_event({
            "eventid": "cowrie.login.failed",
            "src_ip": "999.999.999.999",
        })


def test_reject_invalid_timestamp():
    with pytest.raises(ValueError):
        normalize_cowrie_event({
            "eventid": "cowrie.login.failed",
            "timestamp": "invalid-timestamp",
        })
