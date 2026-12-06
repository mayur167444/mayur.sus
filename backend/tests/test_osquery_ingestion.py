import pytest

from app.db import database
from app.services.event_service import get_events
from app.services import osquery_ingestion_service


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_osquery.db"
    monkeypatch.setattr(database, "DATABASE_PATH", test_db)
    database.initialize_database()
    return test_db


def test_ingest_osquery_results(test_database, monkeypatch):
    monkeypatch.setattr(
        osquery_ingestion_service,
        "run_osquery_query",
        lambda name: [{"name": "macOS", "version": "26.6.2"}],
    )

    result = osquery_ingestion_service.ingest_osquery_results("os_version")

    assert result == {
        "query": "os_version",
        "results_count": 1,
        "events_stored": 1,
    }
    assert len(get_events(source="osquery")) == 1


def test_prevents_duplicate_results(test_database, monkeypatch):
    monkeypatch.setattr(
        osquery_ingestion_service,
        "run_osquery_query",
        lambda name: [{"name": "macOS", "version": "26.6.2"}],
    )

    first = osquery_ingestion_service.ingest_osquery_results("os_version")
    second = osquery_ingestion_service.ingest_osquery_results("os_version")

    assert first["events_stored"] == 1
    assert second["events_stored"] == 0
    assert len(get_events(source="osquery")) == 1


def test_handles_empty_results(test_database, monkeypatch):
    monkeypatch.setattr(
        osquery_ingestion_service,
        "run_osquery_query",
        lambda name: [],
    )

    result = osquery_ingestion_service.ingest_osquery_results("users")

    assert result["results_count"] == 0
    assert result["events_stored"] == 0
    assert get_events(source="osquery") == []


def test_ingests_multiple_results(test_database, monkeypatch):
    monkeypatch.setattr(
        osquery_ingestion_service,
        "run_osquery_query",
        lambda name: [{"pid": "1"}, {"pid": "2"}],
    )

    result = osquery_ingestion_service.ingest_osquery_results("processes")

    assert result["results_count"] == 2
    assert result["events_stored"] == 2
    assert len(get_events(source="osquery")) == 2
