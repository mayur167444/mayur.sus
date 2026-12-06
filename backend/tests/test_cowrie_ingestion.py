
import json

import pytest

from app.db import database
from app.services.event_service import get_events
from app.services.cowrie_ingestion_service import ingest_cowrie_log


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_cowrie.db"
    monkeypatch.setattr(database, "DATABASE_PATH", test_db)
    database.initialize_database()
    return test_db


def test_ingest_cowrie_log(test_database, tmp_path):
    log_file = tmp_path / "cowrie.json"

    events = [
        {
            "timestamp": "2026-11-29T10:00:00Z",
            "eventid": "cowrie.login.failed",
            "src_ip": "192.168.1.100",
            "username": "root",
        },
        {
            "timestamp": "2026-11-29T10:01:00Z",
            "eventid": "cowrie.command.input",
            "src_ip": "192.168.1.101",
            "input": "whoami",
        },
    ]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events) + "\n",
        encoding="utf-8",
    )

    result = ingest_cowrie_log(log_file)

    assert result == {
        "processed": 2,
        "stored": 2,
        "duplicates": 0,
        "failed": 0,
    }

    stored_events = get_events(source="cowrie")

    assert len(stored_events) == 2
    assert all(event["source"] == "cowrie" for event in stored_events)


def test_ingest_empty_log(test_database, tmp_path):
    log_file = tmp_path / "cowrie.json"
    log_file.write_text("", encoding="utf-8")

    result = ingest_cowrie_log(log_file)

    assert result == {
        "processed": 0,
        "stored": 0,
        "duplicates": 0,
        "failed": 0,
    }


def test_ingest_skips_already_processed_events(test_database, tmp_path):
    log_file = tmp_path / "cowrie.json"

    event = {
        "eventid": "cowrie.login.failed",
        "src_ip": "192.168.1.100",
        "username": "root",
    }

    log_file.write_text(json.dumps(event) + "\n", encoding="utf-8")

    first_result = ingest_cowrie_log(log_file)
    second_result = ingest_cowrie_log(log_file)

    assert first_result["stored"] == 1
    assert second_result == {
        "processed": 0,
        "stored": 0,
        "duplicates": 0,
        "failed": 0,
    }

    assert len(get_events(source="cowrie")) == 1


def test_ingest_only_new_appended_events(test_database, tmp_path):
    log_file = tmp_path / "cowrie.json"

    first_event = {
        "eventid": "cowrie.login.failed",
        "src_ip": "192.168.1.100",
    }

    second_event = {
        "eventid": "cowrie.session.connect",
        "src_ip": "192.168.1.101",
    }

    log_file.write_text(
        json.dumps(first_event) + "\n",
        encoding="utf-8",
    )

    first_result = ingest_cowrie_log(log_file)

    with log_file.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(second_event) + "\n")

    second_result = ingest_cowrie_log(log_file)

    assert first_result["stored"] == 1
    assert second_result == {
        "processed": 1,
        "stored": 1,
        "duplicates": 0,
        "failed": 0,
    }

    assert len(get_events(source="cowrie")) == 2


def test_ingest_counts_invalid_event(test_database, tmp_path):
    log_file = tmp_path / "cowrie.json"

    events = [
        {"eventid": "cowrie.login.failed"},
        {"src_ip": "192.168.1.100"},
    ]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events) + "\n",
        encoding="utf-8",
    )

    result = ingest_cowrie_log(log_file)

    assert result == {
        "processed": 2,
        "stored": 1,
        "duplicates": 0,
        "failed": 1,
    }


def test_ingest_missing_log_file(test_database, tmp_path):
    with pytest.raises(FileNotFoundError):
        ingest_cowrie_log(tmp_path / "missing.json")
