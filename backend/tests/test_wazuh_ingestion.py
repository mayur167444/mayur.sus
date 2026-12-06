import json

import pytest

from app.db import database
from app.services.event_service import get_events
from app.services.wazuh_ingestion_service import ingest_wazuh_log


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_wazuh.db"
    monkeypatch.setattr(database, "DATABASE_PATH", test_db)
    database.initialize_database()
    return test_db


def sample_event(rule_id="5710", level=10):
    return {
        "timestamp": "2026-12-01T08:00:00Z",
        "rule": {
            "id": rule_id,
            "level": level,
            "description": "Wazuh test security alert",
        },
        "agent": {"name": "lab-server"},
        "data": {"srcip": "192.168.1.100"},
    }


def test_ingest_wazuh_log(test_database, tmp_path):
    log_file = tmp_path / "alerts.json"
    events = [sample_event(), sample_event("5503", 5)]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events) + "\n",
        encoding="utf-8",
    )

    result = ingest_wazuh_log(log_file)

    assert result == {
        "processed": 2,
        "stored": 2,
        "duplicates": 0,
        "failed": 0,
    }
    stored_events = get_events()
    assert len(stored_events) == 2
    assert all(event["source"] == "wazuh" for event in stored_events)


def test_ingest_counts_invalid_event(test_database, tmp_path):
    log_file = tmp_path / "alerts.json"
    events = [sample_event(), {"rule": "invalid"}]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events) + "\n",
        encoding="utf-8",
    )

    result = ingest_wazuh_log(log_file)

    assert result == {
        "processed": 2,
        "stored": 1,
        "duplicates": 0,
        "failed": 1,
    }


def test_ingest_empty_log(test_database, tmp_path):
    log_file = tmp_path / "alerts.json"
    log_file.write_text("", encoding="utf-8")

    result = ingest_wazuh_log(log_file)

    assert result == {
        "processed": 0,
        "stored": 0,
        "duplicates": 0,
        "failed": 0,
    }


def test_ingest_skips_already_processed_events(test_database, tmp_path):
    log_file = tmp_path / "alerts.json"
    log_file.write_text(
        json.dumps(sample_event()) + "\n",
        encoding="utf-8",
    )

    first_result = ingest_wazuh_log(log_file)
    second_result = ingest_wazuh_log(log_file)

    assert first_result["stored"] == 1
    assert second_result == {
        "processed": 0,
        "stored": 0,
        "duplicates": 0,
        "failed": 0,
    }
    assert len(get_events()) == 1


def test_ingest_only_new_appended_events(test_database, tmp_path):
    log_file = tmp_path / "alerts.json"
    log_file.write_text(
        json.dumps(sample_event()) + "\n",
        encoding="utf-8",
    )

    first_result = ingest_wazuh_log(log_file)

    with log_file.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(sample_event("5503", 5)) + "\n")

    second_result = ingest_wazuh_log(log_file)

    assert first_result["stored"] == 1
    assert second_result == {
        "processed": 1,
        "stored": 1,
        "duplicates": 0,
        "failed": 0,
    }
    assert len(get_events()) == 2


def test_preserves_incomplete_trailing_event(test_database, tmp_path):
    log_file = tmp_path / "alerts.json"
    complete_event = json.dumps(sample_event()) + "\n"
    incomplete_event = '{"rule": {"id": "5503"'

    log_file.write_text(
        complete_event + incomplete_event,
        encoding="utf-8",
    )

    first_result = ingest_wazuh_log(log_file)

    assert first_result["stored"] == 1

    with log_file.open("a", encoding="utf-8") as handle:
        handle.write(', "level": 5, "description": "Completed alert"}}\n')

    second_result = ingest_wazuh_log(log_file)

    assert second_result["stored"] == 1
    assert second_result["failed"] == 0
    assert len(get_events()) == 2
