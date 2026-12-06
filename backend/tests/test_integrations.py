from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_integration_health_returns_all_integrations():
    response = client.get("/api/v1/integrations/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["total"] == 7
    assert len(data["integrations"]) == 7


def test_log_source_not_configured(monkeypatch):
    from app.api.integrations import check_log_source
    monkeypatch.delenv("TEST_LOG_PATH", raising=False)
    result = check_log_source("Test", "TEST_LOG_PATH")
    assert result["status"] == "not_configured"


def test_log_source_missing_file(monkeypatch, tmp_path):
    from app.api.integrations import check_log_source
    monkeypatch.setenv("TEST_LOG_PATH", str(tmp_path / "missing.log"))
    result = check_log_source("Test", "TEST_LOG_PATH")
    assert result["status"] == "unavailable"


def test_log_source_readable_file(monkeypatch, tmp_path):
    from app.api.integrations import check_log_source
    log_file = tmp_path / "test.log"
    log_file.write_text("test event")
    monkeypatch.setenv("TEST_LOG_PATH", str(log_file))
    result = check_log_source("Test", "TEST_LOG_PATH")
    assert result["status"] == "connected"


def test_binary_unavailable(monkeypatch):
    from app.api.integrations import check_binary
    monkeypatch.setattr("app.api.integrations.shutil.which", lambda binary: None)
    result = check_binary("Test", "missing-binary")
    assert result["status"] == "unavailable"


def test_binary_available(monkeypatch):
    from app.api.integrations import check_binary
    monkeypatch.setattr("app.api.integrations.shutil.which", lambda binary: "/usr/bin/test")
    result = check_binary("Test", "test")
    assert result["status"] == "available"
