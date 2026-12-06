import json

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db import database


@pytest.fixture
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "test_wazuh_api.db"
    monkeypatch.setattr(database, "DATABASE_PATH", test_db)
    monkeypatch.delenv("COWRIE_LOG_PATH", raising=False)
    monkeypatch.delenv("WAZUH_ALERT_LOG_PATH", raising=False)

    with TestClient(app) as test_client:
        yield test_client


def sample_event():
    return {
        "timestamp": "2026-12-01T08:00:00Z",
        "rule": {
            "id": "5710",
            "level": 10,
            "description": "Multiple failed SSH login attempts",
        },
        "agent": {"name": "lab-server"},
        "data": {"srcip": "192.168.1.100"},
    }


def test_ingest_wazuh_api_event(client):
    response = client.post(
        "/api/v1/events/wazuh",
        json=sample_event(),
    )

    assert response.status_code == 201
    assert response.json()["source"] == "wazuh"
    assert response.json()["severity"] == "high"


def test_filter_events_by_wazuh_source(client):
    client.post("/api/v1/events/wazuh", json=sample_event())

    response = client.get("/api/v1/events?source=wazuh")

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["source"] == "wazuh"


def test_wazuh_ingest_endpoint(client, monkeypatch, tmp_path):
    log_file = tmp_path / "alerts.json"
    log_file.write_text(
        json.dumps(sample_event()) + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("WAZUH_ALERT_LOG_PATH", str(log_file))

    response = client.post("/api/v1/events/wazuh/ingest")

    assert response.status_code == 200
    assert response.json() == {
        "processed": 1,
        "stored": 1,
        "duplicates": 0,
        "failed": 0,
    }
