
import json

import pytest

from app.db import database
from app.services.event_service import get_events
from app.services.snort_ingestion_service import ingest_snort_log


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_snort.db"
    monkeypatch.setattr(database, "DATABASE_PATH", test_db)
    database.initialize_database()
    return test_db


def test_ingest_snort_log(test_database, tmp_path):
    log_file = tmp_path / "alert_json.txt"

    events = [
        {
            "timestamp": "11/28-10:00:00.000000",
            "proto": "ICMP",
            "src_ap": "192.168.1.100:0",
            "dst_ap": "192.168.1.200:0",
            "rule": "1:1000001:1",
            "action": "allow",
        },
        {
            "timestamp": "11/28-10:01:00.000000",
            "proto": "TCP",
            "src_ap": "192.168.1.101:443",
            "dst_ap": "8.8.8.8:80",
            "rule": "1:1000002:1",
            "action": "allow",
        },
    ]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8",
    )

    result = ingest_snort_log(log_file)

    assert result == {
        "processed": 2,
        "stored": 2,
        "duplicates": 0,
        "failed": 0,
    }

    stored_events = get_events()

    assert len(stored_events) == 2
    assert all(event["source"] == "snort" for event in stored_events)


def test_ingest_counts_invalid_event(test_database, tmp_path):
    log_file = tmp_path / "alert_json.txt"

    events = [
        {
            "proto": "ICMP",
            "rule": "1:1000001:1",
        },
        {
            "proto": "TCP",
        },
    ]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8",
    )

    result = ingest_snort_log(log_file)

    assert result == {
        "processed": 2,
        "stored": 1,
        "duplicates": 0,
        "failed": 1,
    }


def test_ingest_empty_log(test_database, tmp_path):
    log_file = tmp_path / "alert_json.txt"
    log_file.write_text("", encoding="utf-8")

    result = ingest_snort_log(log_file)

    assert result == {
        "processed": 0,
        "stored": 0,
        "duplicates": 0,
        "failed": 0,
    }


def test_ingest_skips_already_processed_events(test_database, tmp_path):
    log_file = tmp_path / "alert_json.txt"

    event = {
        "proto": "ICMP",
        "rule": "1:1000001:1",
        "action": "allow",
    }

    log_file.write_text(
        json.dumps(event) + "\n",
        encoding="utf-8",
    )

    first_result = ingest_snort_log(log_file)
    second_result = ingest_snort_log(log_file)

    assert first_result == {
        "processed": 1,
        "stored": 1,
        "duplicates": 0,
        "failed": 0,
    }

    assert second_result == {
        "processed": 0,
        "stored": 0,
        "duplicates": 0,
        "failed": 0,
    }

    assert len(get_events()) == 1


def test_ingest_only_new_appended_events(test_database, tmp_path):
    log_file = tmp_path / "alert_json.txt"

    first_event = {
        "proto": "ICMP",
        "rule": "1:1000001:1",
        "action": "allow",
    }

    second_event = {
        "proto": "TCP",
        "rule": "1:1000002:1",
        "action": "allow",
    }

    log_file.write_text(
        json.dumps(first_event) + "\n",
        encoding="utf-8",
    )

    first_result = ingest_snort_log(log_file)

    with log_file.open("a", encoding="utf-8") as log_file_handle:
        log_file_handle.write(json.dumps(second_event) + "\n")

    second_result = ingest_snort_log(log_file)

    assert first_result["stored"] == 1

    assert second_result == {
        "processed": 1,
        "stored": 1,
        "duplicates": 0,
        "failed": 0,
    }

    assert len(get_events()) == 2
