
import asyncio

import pytest
from fastapi.testclient import TestClient

from app.main import app, RequestSecurityMiddleware, MAX_REQUEST_SIZE
from app.db import database
from app.schemas.normalized_event import NormalizedEvent
from app.services.normalization_service import normalize_event


@pytest.fixture
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "test_mayur_sus.db"
    monkeypatch.setattr(database, "DATABASE_PATH", test_db)
    monkeypatch.delenv("COWRIE_LOG_PATH", raising=False)

    with TestClient(app) as test_client:
        yield test_client



def test_database_initialization_enables_wal(tmp_path, monkeypatch):
    test_db = tmp_path / "fresh_wal_test.db"
    monkeypatch.setattr(database, "DATABASE_PATH", test_db)

    database.initialize_database()

    with database.get_connection() as connection:
        result = connection.execute(
            "PRAGMA journal_mode"
        ).fetchone()

    assert result[0].lower() == "wal"


def test_health_check(client):
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert response.json()["database"] == "connected"


def test_health_check_database_failure(client, monkeypatch):
    import app.api.health as health_module

    def failing_connection():
        raise RuntimeError("Sensitive database error")

    monkeypatch.setattr(health_module, "get_connection", failing_connection)

    response = client.get("/api/v1/health")

    assert response.status_code == 503
    assert response.json()["status"] == "unhealthy"
    assert response.json()["database"] == "disconnected"
    assert "Sensitive database error" not in response.text


def test_create_event(client):
    payload = {
        "source": "suricata",
        "event_type": "TEST_ALERT",
        "severity": "high",
        "message": "Automated test security event",
        "source_ip": "192.168.1.100",
        "hostname": "test-machine",
        "raw_event": {"test": True}
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 201
    assert response.json()["event_type"] == "TEST_ALERT"
    assert response.json()["severity"] == "high"


def test_filter_events_by_severity(client):
    events = [
        {
            "source": "suricata",
            "event_type": "HIGH_ALERT",
            "severity": "high",
            "message": "High severity test"
        },
        {
            "source": "wazuh",
            "event_type": "INFO_EVENT",
            "severity": "info",
            "message": "Informational test"
        }
    ]

    for event in events:
        client.post("/api/v1/events", json=event)

    response = client.get("/api/v1/events?severity=high")

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["severity"] == "high"


def test_dashboard_metrics(client):
    payload = {
        "source": "suricata",
        "event_type": "METRICS_TEST",
        "severity": "critical",
        "message": "Metrics test event"
    }

    client.post("/api/v1/events", json=payload)

    response = client.get("/api/v1/metrics")

    assert response.status_code == 200

    metrics = response.json()

    assert metrics["total_events"] == 1
    assert metrics["severity_counts"]["critical"] == 1
    assert metrics["source_counts"]["suricata"] == 1


def test_reject_invalid_ip(client):
    payload = {
        "source": "suricata",
        "event_type": "INVALID_IP_TEST",
        "severity": "high",
        "message": "Testing invalid IP validation",
        "source_ip": "999.999.999.999"
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 422


def test_reject_empty_message(client):
    payload = {
        "source": "manual",
        "event_type": "EMPTY_MESSAGE_TEST",
        "severity": "low",
        "message": "   "
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 422


def test_reject_unknown_fields(client):
    payload = {
        "source": "manual",
        "event_type": "UNKNOWN_FIELD_TEST",
        "severity": "info",
        "message": "Testing extra field rejection",
        "unexpected_field": "not_allowed"
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 422


def test_security_headers(client):
    response = client.get("/")

    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"


def test_request_body_size_limit(client):
    response = client.post(
        "/api/v1/events",
        headers={"Content-Length": str(2 * 1024 * 1024)},
        content=b"{}"
    )

    assert response.status_code == 413


@pytest.mark.parametrize(
    "invalid_length",
    ["invalid", "+10", "-1", " 10"],
)
def test_invalid_content_length(client, invalid_length):
    response = client.post(
        "/api/v1/events",
        headers={"Content-Length": invalid_length},
        content=b"{}"
    )

    assert response.status_code == 400


def test_cors_allows_dashboard_origin(client):
    response = client.options(
        "/api/v1/events",
        headers={
            "Origin": "http://127.0.0.1:5173",
            "Access-Control-Request-Method": "POST",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == (
        "http://127.0.0.1:5173"
    )


def test_cors_rejects_unknown_origin(client):
    response = client.options(
        "/api/v1/events",
        headers={
            "Origin": "https://example.com",
            "Access-Control-Request-Method": "POST",
        },
    )

    assert "access-control-allow-origin" not in response.headers


def test_normalized_event_accepts_valid_data():
    event = NormalizedEvent(
        source="suricata",
        event_type="NETWORK_ALERT",
        severity="high",
        message="Suspicious network activity detected",
        source_ip="192.168.1.100",
        destination_ip="192.168.1.200",
        hostname="lab-machine",
        raw_event={"alert": {"signature": "Test alert"}}
    )

    assert event.source == "suricata"
    assert event.severity == "high"
    assert event.source_ip == "192.168.1.100"
    assert event.destination_ip == "192.168.1.200"


def test_normalized_event_rejects_invalid_source():
    with pytest.raises(ValueError):
        NormalizedEvent(
            source="unknown",
            event_type="TEST",
            severity="high",
            message="Invalid source test"
        )


def test_normalize_event_service():
    event = normalize_event(
        source="suricata",
        event_type="NETWORK_ALERT",
        severity="high",
        message="Suspicious network activity",
        source_ip="192.168.1.100",
        destination_ip="192.168.1.200",
        hostname="lab-machine",
        raw_event={"signature": "Test alert"}
    )

    assert isinstance(event, NormalizedEvent)
    assert event.source == "suricata"
    assert event.event_type == "NETWORK_ALERT"
    assert event.source_ip == "192.168.1.100"
    assert event.destination_ip == "192.168.1.200"


def test_normalize_event_rejects_invalid_severity():
    with pytest.raises(ValueError):
        normalize_event(
            source="suricata",
            event_type="NETWORK_ALERT",
            severity="unknown",
            message="Invalid severity test"
        )

def test_create_event_with_destination_ip(client):
    payload = {
        "source": "suricata",
        "event_type": "NETWORK_ALERT",
        "severity": "high",
        "message": "Test destination IP storage",
        "source_ip": "192.168.1.100",
        "destination_ip": "192.168.1.200",
        "hostname": "lab-machine"
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 201
    assert response.json()["source_ip"] == "192.168.1.100"
    assert response.json()["destination_ip"] == "192.168.1.200"

    events_response = client.get("/api/v1/events")

    assert events_response.status_code == 200
    assert events_response.json()[0]["destination_ip"] == "192.168.1.200"


def test_reject_invalid_destination_ip(client):
    payload = {
        "source": "suricata",
        "event_type": "INVALID_DESTINATION_TEST",
        "severity": "high",
        "message": "Testing invalid destination IP",
        "destination_ip": "999.999.999.999"
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 422

def test_ingest_suricata_event(client):
    payload = {
        "timestamp": "2026-11-28T10:00:00Z",
        "event_type": "alert",
        "src_ip": "192.168.1.100",
        "dest_ip": "192.168.1.200",
        "alert": {
            "signature": "Suricata API integration test",
            "severity": 1
        }
    }

    response = client.post(
        "/api/v1/events/suricata",
        json=payload
    )

    assert response.status_code == 201

    event = response.json()

    assert event["source"] == "suricata"
    assert event["event_type"] == "SURICATA_ALERT"
    assert event["severity"] == "high"
    assert event["source_ip"] == "192.168.1.100"
    assert event["destination_ip"] == "192.168.1.200"

    events_response = client.get("/api/v1/events")

    assert events_response.status_code == 200
    assert any(
        item["message"] == "Suricata API integration test"
        for item in events_response.json()
    )


def test_suricata_api_rejects_missing_event_type(client):
    response = client.post(
        "/api/v1/events/suricata",
        json={"src_ip": "192.168.1.100"}
    )

    assert response.status_code == 422


def test_suricata_api_rejects_invalid_ip(client):
    payload = {
        "event_type": "alert",
        "src_ip": "999.999.999.999",
        "alert": {
            "signature": "Invalid IP test",
            "severity": 1
        }
    }

    response = client.post(
        "/api/v1/events/suricata",
        json=payload
    )

    assert response.status_code == 422

def test_suricata_ingest_endpoint_requires_log_path(client, monkeypatch):
    monkeypatch.delenv("SURICATA_EVE_LOG_PATH", raising=False)

    response = client.post("/api/v1/events/suricata/ingest")

    assert response.status_code == 503
    assert "not configured" in response.json()["detail"]


def test_suricata_ingest_endpoint(client, monkeypatch, tmp_path):
    import json

    log_file = tmp_path / "eve.json"

    event = {
        "timestamp": "2026-11-28T10:00:00Z",
        "event_type": "alert",
        "src_ip": "192.168.1.100",
        "dest_ip": "192.168.1.200",
        "alert": {
            "signature": "API ingestion test",
            "severity": 1,
        },
    }

    log_file.write_text(json.dumps(event), encoding="utf-8")

    monkeypatch.setenv("SURICATA_EVE_LOG_PATH", str(log_file))

    response = client.post("/api/v1/events/suricata/ingest")

    assert response.status_code == 200
    assert response.json() == {
        "processed": 1,
        "stored": 1,
        "duplicates": 0,
        "failed": 0,
    }

def test_suricata_ingest_endpoint_skips_duplicates(
    client, monkeypatch, tmp_path
):
    import json

    log_file = tmp_path / "eve.json"

    event = {
        "timestamp": "2026-11-28T10:00:00Z",
        "event_type": "alert",
        "src_ip": "192.168.1.100",
        "dest_ip": "192.168.1.200",
        "alert": {
            "signature": "Duplicate API test",
            "severity": 1,
        },
    }

    log_file.write_text(json.dumps(event), encoding="utf-8")

    monkeypatch.setenv("SURICATA_EVE_LOG_PATH", str(log_file))

    first_response = client.post("/api/v1/events/suricata/ingest")
    second_response = client.post("/api/v1/events/suricata/ingest")

    assert first_response.status_code == 200
    assert second_response.status_code == 200

    assert first_response.json()["stored"] == 1
    assert first_response.json()["duplicates"] == 0

    assert second_response.json()["stored"] == 0
    assert second_response.json()["processed"] == 0
    assert second_response.json()["duplicates"] == 0
    assert second_response.json()["stored"] == 0

def test_ingest_snort_event(client):
    payload = {
        "timestamp": "11/28-10:00:00.000000",
        "proto": "ICMP",
        "src_ap": "192.168.1.100:0",
        "dst_ap": "192.168.1.200:0",
        "rule": "1:1000001:1",
        "action": "allow",
    }

    response = client.post(
        "/api/v1/events/snort",
        json=payload,
    )

    assert response.status_code == 201

    event = response.json()

    assert event["source"] == "snort"
    assert event["event_type"] == "SNORT_ICMP"
    assert event["severity"] == "medium"
    assert event["source_ip"] == "192.168.1.100"
    assert event["destination_ip"] == "192.168.1.200"


def test_snort_api_rejects_missing_rule(client):
    response = client.post(
        "/api/v1/events/snort",
        json={"proto": "ICMP"},
    )

    assert response.status_code == 422


def test_snort_ingest_endpoint_requires_log_path(
    client, monkeypatch
):
    monkeypatch.delenv("SNORT_ALERT_LOG_PATH", raising=False)

    response = client.post("/api/v1/events/snort/ingest")

    assert response.status_code == 503
    assert "not configured" in response.json()["detail"]


def test_snort_ingest_endpoint(client, monkeypatch, tmp_path):
    import json

    log_file = tmp_path / "alert_json.txt"

    event = {
        "timestamp": "11/28-10:00:00.000000",
        "proto": "ICMP",
        "src_ap": "192.168.1.100:0",
        "dst_ap": "192.168.1.200:0",
        "rule": "1:1000001:1",
        "action": "allow",
    }

    log_file.write_text(
        "Loading snort.lua:\n"
        + json.dumps(event)
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("SNORT_ALERT_LOG_PATH", str(log_file))

    response = client.post("/api/v1/events/snort/ingest")

    assert response.status_code == 200

    assert response.json() == {
        "processed": 1,
        "stored": 1,
        "duplicates": 0,
        "failed": 0,
    }

def test_ingest_cowrie_event(client):
    payload = {
        "timestamp": "2026-11-29T10:00:00Z",
        "eventid": "cowrie.login.failed",
        "src_ip": "192.168.1.100",
        "dst_ip": "192.168.1.20",
        "username": "root",
    }

    response = client.post(
        "/api/v1/events/cowrie",
        json=payload,
    )

    assert response.status_code == 201

    event = response.json()

    assert event["source"] == "cowrie"
    assert event["event_type"] == "COWRIE_LOGIN_FAILED"
    assert event["severity"] == "high"
    assert event["source_ip"] == "192.168.1.100"
    assert event["destination_ip"] == "192.168.1.20"


def test_cowrie_api_rejects_missing_eventid(client):
    response = client.post(
        "/api/v1/events/cowrie",
        json={"src_ip": "192.168.1.100"},
    )

    assert response.status_code == 422


def test_cowrie_api_rejects_invalid_source_ip(client):
    response = client.post(
        "/api/v1/events/cowrie",
        json={
            "eventid": "cowrie.login.failed",
            "src_ip": "999.999.999.999",
        },
    )

    assert response.status_code == 422


def test_cowrie_ingest_endpoint_requires_log_path(
    client, monkeypatch
):
    monkeypatch.delenv("COWRIE_LOG_PATH", raising=False)

    response = client.post("/api/v1/events/cowrie/ingest")

    assert response.status_code == 503
    assert "not configured" in response.json()["detail"]


def test_cowrie_ingest_endpoint(client, monkeypatch, tmp_path):
    import json

    log_file = tmp_path / "cowrie.json"

    event = {
        "timestamp": "2026-11-29T10:00:00Z",
        "eventid": "cowrie.login.failed",
        "src_ip": "192.168.1.100",
        "username": "root",
    }

    log_file.write_text(
        json.dumps(event) + "\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("COWRIE_LOG_PATH", str(log_file))

    response = client.post("/api/v1/events/cowrie/ingest")

    assert response.status_code == 200

    assert response.json() == {
        "processed": 1,
        "stored": 1,
        "duplicates": 0,
        "failed": 0,
    }


def test_list_events_filter_by_cowrie_source(client):
    payload = {
        "eventid": "cowrie.login.failed",
        "src_ip": "192.168.1.100",
    }

    client.post("/api/v1/events/cowrie", json=payload)

    response = client.get(
        "/api/v1/events",
        params={"source": "cowrie"},
    )

    assert response.status_code == 200

    events = response.json()

    assert len(events) >= 1
    assert all(event["source"] == "cowrie" for event in events)




def test_request_body_limit_without_content_length():
    chunks = [
        {"type": "http.request", "body": b"x" * 700_000, "more_body": True},
        {"type": "http.request", "body": b"x" * 350_000, "more_body": False},
    ]
    sent = []
    index = 0

    async def receive():
        nonlocal index
        message = chunks[index]
        index += 1
        return message

    async def send(message):
        sent.append(message)

    async def downstream(scope, receive, send):
        raise AssertionError("Oversized request reached the application.")

    middleware = RequestSecurityMiddleware(downstream, MAX_REQUEST_SIZE)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/events",
        "headers": [],
    }

    asyncio.run(middleware(scope, receive, send))

    response_start = next(
        message for message in sent
        if message["type"] == "http.response.start"
    )

    assert response_start["status"] == 413



def test_reject_content_length_with_transfer_encoding():
    sent = []

    async def receive():
        raise AssertionError("Conflicting headers should be rejected before reading.")

    async def send(message):
        sent.append(message)

    async def downstream(scope, receive, send):
        raise AssertionError("Conflicting headers reached the application.")

    middleware = RequestSecurityMiddleware(downstream, MAX_REQUEST_SIZE)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/events",
        "headers": [
            (b"content-length", b"10"),
            (b"transfer-encoding", b"chunked"),
        ],
    }

    asyncio.run(middleware(scope, receive, send))

    response_start = next(
        message for message in sent
        if message["type"] == "http.response.start"
    )

    assert response_start["status"] == 400


def test_reject_duplicate_content_length_headers():
    sent = []

    async def receive():
        raise AssertionError("Duplicate headers should be rejected before reading.")

    async def send(message):
        sent.append(message)

    async def downstream(scope, receive, send):
        raise AssertionError("Duplicate headers reached the application.")

    middleware = RequestSecurityMiddleware(downstream, MAX_REQUEST_SIZE)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/events",
        "headers": [
            (b"content-length", b"100"),
            (b"content-length", b"200"),
        ],
    }

    asyncio.run(middleware(scope, receive, send))

    response_start = next(
        message for message in sent
        if message["type"] == "http.response.start"
    )

    assert response_start["status"] == 400



@pytest.mark.parametrize(
    ("declared_size", "actual_body"),
    [
        (2, b"four"),
        (10, b"four"),
    ],
)
def test_reject_content_length_mismatch(declared_size, actual_body):
    sent = []

    async def receive():
        return {
            "type": "http.request",
            "body": actual_body,
            "more_body": False,
        }

    async def send(message):
        sent.append(message)

    async def downstream(scope, receive, send):
        raise AssertionError("Mismatched request reached the application.")

    middleware = RequestSecurityMiddleware(downstream, MAX_REQUEST_SIZE)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/events",
        "headers": [
            (b"content-length", str(declared_size).encode()),
        ],
    }

    asyncio.run(middleware(scope, receive, send))

    response_start = next(
        message for message in sent
        if message["type"] == "http.response.start"
    )

    assert response_start["status"] == 400


def test_list_events_filter_by_clamav_source(client):
    payload = {
        "source": "clamav",
        "event_type": "CLAMAV_DETECTION",
        "severity": "critical",
        "message": "Test ClamAV detection",
        "raw_event": {"test": True},
    }

    create_response = client.post("/api/v1/events", json=payload)
    assert create_response.status_code == 201

    response = client.get(
        "/api/v1/events",
        params={"source": "clamav"},
    )

    assert response.status_code == 200
    events = response.json()
    assert len(events) == 1
    assert events[0]["source"] == "clamav"
    assert events[0]["event_type"] == "CLAMAV_DETECTION"
