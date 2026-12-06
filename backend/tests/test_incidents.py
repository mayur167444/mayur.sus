import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db import database


@pytest.fixture
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "test_incidents.db"
    monkeypatch.setattr(database, "DATABASE_PATH", test_db)
    monkeypatch.delenv("COWRIE_LOG_PATH", raising=False)

    with TestClient(app) as test_client:
        yield test_client


def create_event(client, event_type, source_ip, severity="high", minutes=0):
    timestamp = f"2026-11-30T10:{minutes:02d}:00+00:00"
    response = client.post(
        "/api/v1/events",
        json={
            "source": "suricata",
            "event_type": event_type,
            "severity": severity,
            "message": f"Test event {event_type}",
            "source_ip": source_ip,
            "timestamp": timestamp,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_correlates_same_ip_events(client):
    create_event(client, "ALERT_ONE", "192.0.2.10", "high", 0)
    create_event(client, "ALERT_TWO", "192.0.2.10", "critical", 5)

    response = client.post("/api/v1/incidents/correlate")

    assert response.status_code == 200
    assert response.json()["created_count"] == 1

    incidents = client.get("/api/v1/incidents").json()
    assert len(incidents) == 1
    assert incidents[0]["source_ip"] == "192.0.2.10"
    assert incidents[0]["severity"] == "critical"
    assert incidents[0]["event_count"] == 2


def test_does_not_correlate_different_ips(client):
    create_event(client, "ALERT_ONE", "192.0.2.11", "high", 0)
    create_event(client, "ALERT_TWO", "192.0.2.12", "high", 2)

    response = client.post("/api/v1/incidents/correlate")

    assert response.status_code == 200
    assert response.json()["created_count"] == 0
    assert client.get("/api/v1/incidents").json() == []


def test_correlation_is_idempotent(client):
    create_event(client, "ALERT_ONE", "192.0.2.13", "high", 0)
    create_event(client, "ALERT_TWO", "192.0.2.13", "high", 3)

    first = client.post("/api/v1/incidents/correlate")
    second = client.post("/api/v1/incidents/correlate")

    assert first.json()["created_count"] == 1
    assert second.json()["created_count"] == 0
    assert len(client.get("/api/v1/incidents").json()) == 1


def test_incident_details_and_status_update(client):
    create_event(client, "ALERT_ONE", "192.0.2.14", "high", 0)
    create_event(client, "ALERT_TWO", "192.0.2.14", "critical", 4)

    correlation = client.post("/api/v1/incidents/correlate").json()
    incident_id = correlation["incident_ids"][0]

    details = client.get(f"/api/v1/incidents/{incident_id}")
    assert details.status_code == 200
    assert details.json()["event_count"] == 2
    assert len(details.json()["events"]) == 2

    update = client.patch(
        f"/api/v1/incidents/{incident_id}",
        json={"status": "investigating"},
    )
    assert update.status_code == 200
    assert update.json()["status"] == "investigating"

    resolved = client.patch(
        f"/api/v1/incidents/{incident_id}",
        json={"status": "resolved"},
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"


def test_rejects_invalid_incident_status(client):
    response = client.patch(
        "/api/v1/incidents/1",
        json={"status": "closed"},
    )

    assert response.status_code == 422


def test_incident_not_found(client):
    response = client.get("/api/v1/incidents/999")
    assert response.status_code == 404
