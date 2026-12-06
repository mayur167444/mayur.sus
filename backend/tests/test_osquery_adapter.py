import pytest

from app.adapters.osquery import (
    normalize_osquery_event,
    parse_osquery_timestamp,
)
from app.schemas.normalized_event import NormalizedEvent


def test_normalize_osquery_event():
    raw = {
        "action": "added",
        "name": "processes",
        "hostIdentifier": "mac",
        "calendarTime": "Tue Dec  1 20:00:00 2026 UTC",
    }
    event = normalize_osquery_event(raw)
    assert isinstance(event, NormalizedEvent)
    assert event.source == "osquery"
    assert event.event_type == "OSQUERY_PROCESSES"
    assert event.severity == "medium"
    assert event.hostname == "mac"
    assert event.raw_event == raw


def test_snapshot_event_is_info():
    event = normalize_osquery_event({"name": "os_version"})
    assert event.severity == "info"
    assert event.event_type == "OSQUERY_OS_VERSION"


def test_removed_event_is_medium():
    event = normalize_osquery_event({"action": "removed", "name": "users"})
    assert event.severity == "medium"


def test_reject_non_object_event():
    with pytest.raises(ValueError):
        normalize_osquery_event("invalid")


def test_reject_empty_event():
    with pytest.raises(ValueError):
        normalize_osquery_event({})


def test_parse_osquery_timestamp():
    timestamp = parse_osquery_timestamp("Tue Dec  1 20:00:00 2026 UTC")
    assert timestamp.year == 2026
    assert timestamp.month == 12
    assert timestamp.day == 1
    assert timestamp.hour == 20
    assert timestamp.tzinfo is not None


def test_reject_invalid_timestamp():
    with pytest.raises(ValueError):
        parse_osquery_timestamp("invalid timestamp")
