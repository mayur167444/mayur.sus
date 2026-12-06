
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db import database


EICAR_CONTENT = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


@pytest.fixture
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "test_yara.db"
    monkeypatch.setattr(database, "DATABASE_PATH", test_db)

    with TestClient(app) as test_client:
        yield test_client


def test_yara_detects_eicar_file(client):
    response = client.post(
        "/api/v1/scan/yara",
        files={"file": ("eicar-test.txt", EICAR_CONTENT, "text/plain")},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "completed"
    assert data["filename"] == "eicar-test.txt"
    assert data["matches"] == 1
    assert data["stored"] == 1
    assert data["results"][0]["rule"] == "EICAR_Test_File"


def test_yara_ignores_harmless_file(client):
    response = client.post(
        "/api/v1/scan/yara",
        files={
            "file": (
                "normal-test.txt",
                b"This is a harmless file.",
                "text/plain",
            )
        },
    )

    assert response.status_code == 200
    assert response.json()["matches"] == 0
    assert response.json()["stored"] == 0
    assert response.json()["results"] == []


def test_yara_rejects_missing_file(client):
    response = client.post("/api/v1/scan/yara")

    assert response.status_code == 422


def test_yara_rejects_oversized_file(client):
    large_content = b"A" * (900 * 1024 + 1)

    response = client.post(
        "/api/v1/scan/yara",
        files={
            "file": (
                "large-test.bin",
                large_content,
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 413
    assert "900 KB" in response.json()["detail"]


def test_yara_sanitizes_uploaded_filename(client):
    response = client.post(
        "/api/v1/scan/yara",
        files={
            "file": (
                "../../evil.txt",
                EICAR_CONTENT,
                "text/plain",
            )
        },
    )

    assert response.status_code == 200
    assert response.json()["filename"] == "evil.txt"
    assert response.json()["file"] == "evil.txt"


def test_yara_handles_missing_rules(client, monkeypatch, tmp_path):
    from app.services import yara_service

    empty_rules_dir = tmp_path / "empty_rules"
    empty_rules_dir.mkdir()

    monkeypatch.setattr(
        yara_service,
        "RULES_DIR",
        empty_rules_dir,
    )

    response = client.post(
        "/api/v1/scan/yara",
        files={"file": ("test.txt", EICAR_CONTENT, "text/plain")},
    )

    assert response.status_code == 500
    assert response.json()["detail"] == "YARA rules unavailable"


def test_yara_prevents_duplicate_events(client):
    uploaded_file = {
        "file": ("duplicate-test.txt", EICAR_CONTENT, "text/plain")
    }

    first_response = client.post(
        "/api/v1/scan/yara",
        files=uploaded_file,
    )

    second_response = client.post(
        "/api/v1/scan/yara",
        files=uploaded_file,
    )

    assert first_response.status_code == 200
    assert second_response.status_code == 200

    assert first_response.json()["stored"] == 1
    assert second_response.json()["stored"] == 0

    assert second_response.json()["matches"] == 1
def test_yara_validate_accepts_valid_rule(client):
    response = client.post(
        "/api/v1/scan/yara/validate",
        json={
            "rule_content": """
                rule TestRule {
                    strings:
                        $a = "hello"
                    condition:
                        $a
                }
            """
        },
    )

    assert response.status_code == 200
    assert response.json() == {
        "valid": True,
        "error": None,
    }


def test_yara_validate_rejects_invalid_rule(client):
    response = client.post(
        "/api/v1/scan/yara/validate",
        json={
            "rule_content": """
                rule BrokenRule {
                    strings:
                        $a = "hello"
                    condition:
                }
            """
        },
    )

    assert response.status_code == 200
    assert response.json()["valid"] is False
    assert response.json()["error"] is not None


def test_yara_validate_rejects_empty_rule(client):
    response = client.post(
        "/api/v1/scan/yara/validate",
        json={"rule_content": ""},
    )

    assert response.status_code == 200
    assert response.json() == {
        "valid": False,
        "error": "Rule content cannot be empty",
    }


def test_yara_validate_rejects_whitespace_rule(client):
    response = client.post(
        "/api/v1/scan/yara/validate",
        json={"rule_content": "   \n\t  "},
    )

    assert response.status_code == 200
    assert response.json()["valid"] is False
    assert response.json()["error"] == "Rule content cannot be empty"
def test_yara_validate_rejects_oversized_rule(client):
    response = client.post(
        "/api/v1/scan/yara/validate",
        json={
            "rule_content": "A" * (65 * 1024),
        },
    )

    assert response.status_code == 413
    assert response.json()["detail"] == (
        "YARA rule exceeds the 64 KB size limit"
    )
def test_yara_delete_custom_rule(client, monkeypatch, tmp_path):
    from app.api import yara as yara_api

    custom_dir = tmp_path / "custom"
    custom_dir.mkdir()

    rule_file = custom_dir / "test_custom.yar"
    rule_file.write_text(
        'rule TestCustom { strings: $a = "hello" condition: $a }'
    )

    monkeypatch.setattr(
        yara_api,
        "CUSTOM_RULES_DIR",
        custom_dir,
    )

    response = client.delete(
        "/api/v1/scan/yara/rules/test_custom.yar"
    )

    assert response.status_code == 200
    assert response.json() == {
        "status": "deleted",
        "filename": "test_custom.yar",
    }
    assert not rule_file.exists()


def test_yara_delete_rejects_invalid_filename(client):
    response = client.delete(
        "/api/v1/scan/yara/rules/invalid%20name.yar"
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid rule filename"


def test_yara_delete_returns_404_for_missing_rule(
    client, monkeypatch, tmp_path
):
    from app.api import yara as yara_api

    custom_dir = tmp_path / "custom"
    custom_dir.mkdir()

    monkeypatch.setattr(
        yara_api,
        "CUSTOM_RULES_DIR",
        custom_dir,
    )

    response = client.delete(
        "/api/v1/scan/yara/rules/not_found.yar"
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Custom YARA rule not found"
