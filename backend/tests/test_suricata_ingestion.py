
import json

import pytest

from app.db import database
from app.services.event_service import get_events
from app.services.suricata_ingestion_service import ingest_suricata_log


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_suricata.db"
    monkeypatch.setattr(database, "DATABASE_PATH", test_db)
    database.initialize_database()
    return test_db


def test_ingest_suricata_log(test_database, tmp_path):
    log_file = tmp_path / "eve.json"

    events = [
        {
            "timestamp": "2026-11-28T10:00:00Z",
            "event_type": "alert",
            "src_ip": "192.168.1.100",
            "dest_ip": "192.168.1.200",
            "alert": {
                "signature": "Test Suricata Alert",
                "severity": 1,
            },
        },
        {
            "event_type": "dns",
            "src_ip": "192.168.1.101",
            "dest_ip": "8.8.8.8",
        },
    ]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8",
    )

    result = ingest_suricata_log(log_file)

    assert result == {
        "processed": 2,
        "stored": 2,
        "duplicates": 0,
        "failed": 0,
    }

    stored_events = get_events()

    assert len(stored_events) == 2
    assert stored_events[0]["source"] == "suricata"


def test_ingest_counts_invalid_event(test_database, tmp_path):
    log_file = tmp_path / "eve.json"

    events = [
        {"event_type": "alert"},
        {"src_ip": "192.168.1.100"},
    ]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8",
    )

    result = ingest_suricata_log(log_file)

    assert result == {
        "processed": 2,
        "stored": 1,
        "duplicates": 0,
        "failed": 1,
    }


def test_ingest_empty_log(test_database, tmp_path):
    log_file = tmp_path / "eve.json"
    log_file.write_text("", encoding="utf-8")

    result = ingest_suricata_log(log_file)

    assert result == {
        "processed": 0,
        "stored": 0,
        "duplicates": 0,
        "failed": 0,
    }


def test_ingest_skips_duplicate_events(test_database, tmp_path):
    log_file = tmp_path / "eve.json"

    event = {
        "timestamp": "2026-11-28T10:00:00Z",
        "event_type": "alert",
        "src_ip": "192.168.1.100",
        "dest_ip": "192.168.1.200",
        "alert": {
            "signature": "Duplicate test alert",
            "severity": 1,
        },
    }

    log_file.write_text(json.dumps(event), encoding="utf-8")

    first_result = ingest_suricata_log(log_file)
    second_result = ingest_suricata_log(log_file)

    assert first_result == {
        "processed": 1,
        "stored": 1,
        "duplicates": 0,
        "failed": 0,
    }

    # No new data: the saved offset skips the old event.
    assert second_result == {
        "processed": 0,
        "stored": 0,
        "duplicates": 0,
        "failed": 0,
    }

    assert len(get_events()) == 1


def test_ingest_only_new_appended_events(test_database, tmp_path):
    log_file = tmp_path / "eve.json"

    first_event = {
        "timestamp": "2026-11-28T10:00:00Z",
        "event_type": "alert",
        "alert": {
            "signature": "First alert",
            "severity": 1,
        },
    }

    second_event = {
        "timestamp": "2026-11-28T10:01:00Z",
        "event_type": "dns",
        "src_ip": "192.168.1.101",
    }

    log_file.write_text(
        json.dumps(first_event) + "\n",
        encoding="utf-8",
    )

    first_result = ingest_suricata_log(log_file)

    with log_file.open("a", encoding="utf-8") as log_file_handle:
        log_file_handle.write(json.dumps(second_event) + "\n")

    second_result = ingest_suricata_log(log_file)

    assert first_result["stored"] == 1
    assert second_result == {
        "processed": 1,
        "stored": 1,
        "duplicates": 0,
        "failed": 0,
    }

    assert len(get_events()) == 2


def test_ingest_continues_after_invalid_event(test_database, tmp_path):
    log_file = tmp_path / "eve.json"

    events = [
        {"src_ip": "192.168.1.100"},
        {
            "timestamp": "2026-11-28T10:02:00Z",
            "event_type": "dns",
            "src_ip": "192.168.1.102",
        },
    ]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events) + "\n",
        encoding="utf-8",
    )

    result = ingest_suricata_log(log_file)

    assert result == {
        "processed": 2,
        "stored": 1,
        "duplicates": 0,
        "failed": 1,
    }

    stored_events = get_events()
    assert len(stored_events) == 1
    assert stored_events[0]["source"] == "suricata"


def test_ingest_detects_replaced_log_file(test_database, tmp_path):
    log_file = tmp_path / "eve.json"
    rotated_file = tmp_path / "eve.json.1"

    old_event = {
        "event_type": "dns",
        "src_ip": "192.168.1.100",
        "padding": "a" * 100,
    }
    new_event = {
        "event_type": "dns",
        "src_ip": "192.168.1.101",
        "padding": "b" * 500,
    }

    log_file.write_text(json.dumps(old_event) + "\n", encoding="utf-8")
    first_result = ingest_suricata_log(log_file)
    old_offset = log_file.stat().st_size

    log_file.rename(rotated_file)
    log_file.write_text(json.dumps(new_event) + "\n", encoding="utf-8")

    assert log_file.stat().st_ino != rotated_file.stat().st_ino
    assert log_file.stat().st_size > old_offset

    second_result = ingest_suricata_log(log_file)

    assert first_result["stored"] == 1
    assert second_result == {
        "processed": 1,
        "stored": 1,
        "duplicates": 0,
        "failed": 0,
    }
    assert len(get_events()) == 2
