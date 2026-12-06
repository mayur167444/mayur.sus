import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.api import osquery


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_collect_osquery_data(client, monkeypatch):
    def fake_ingest(query_name):
        return {
            "query": query_name,
            "results_count": 1,
            "events_stored": 1,
        }

    monkeypatch.setattr(osquery, "ingest_osquery_results", fake_ingest)
    response = client.post("/api/v1/osquery/collect/os_version")

    assert response.status_code == 200
    assert response.json()["query"] == "os_version"
    assert response.json()["events_stored"] == 1


def test_reject_unsupported_query(client, monkeypatch):
    def fake_ingest(query_name):
        raise ValueError("Unsupported osquery query")

    monkeypatch.setattr(osquery, "ingest_osquery_results", fake_ingest)
    response = client.post("/api/v1/osquery/collect/invalid_query")

    assert response.status_code == 422


def test_osquery_runtime_error(client, monkeypatch):
    def fake_ingest(query_name):
        raise RuntimeError("osqueryi executable not found")

    monkeypatch.setattr(osquery, "ingest_osquery_results", fake_ingest)
    response = client.post("/api/v1/osquery/collect/os_version")

    assert response.status_code == 503


def test_osquery_inventory_query_filter(client, monkeypatch):
    records = [
        {
            "id": 1,
            "hostname": "mac.local",
            "timestamp": "2026-12-02",
            "raw_event": {"name": "installed_apps", "result": {"name": "Python.app"}},
        },
        {
            "id": 2,
            "hostname": "mac.local",
            "timestamp": "2026-12-02",
            "raw_event": {"name": "processes", "result": {"name": "python"}},
        },
    ]
    monkeypatch.setattr(osquery, "get_events", lambda **kwargs: records)
    monkeypatch.setattr(osquery, "count_events", lambda **kwargs: 250)
    monkeypatch.setattr(osquery, "count_events", lambda **kwargs: 1)
    response = client.get("/api/v1/osquery/inventory?query=installed_apps")
    assert response.status_code == 200
    assert response.json()["total_records"] == 1
    assert response.json()["items"][0]["query"] == "installed_apps"


def test_osquery_inventory_limit_cap(client, monkeypatch):
    records = [
        {
            "id": i,
            "hostname": "mac.local",
            "timestamp": "2026-12-02",
            "raw_event": {"name": "installed_apps", "result": {"name": f"App{i}"}},
        }
        for i in range(250)
    ]
    monkeypatch.setattr(
        osquery,
        "get_events",
        lambda **kwargs: records[kwargs.get("offset", 0):kwargs.get("offset", 0) + kwargs.get("limit", 100)],
    )
    monkeypatch.setattr(osquery, "count_events", lambda **kwargs: 250)
    response = client.get("/api/v1/osquery/inventory?limit=500")
    assert response.status_code == 200
    assert response.json()["total_records"] == 250
    assert len(response.json()["items"]) == 200
