from fastapi.testclient import TestClient

from app.main import app
from app.api import clamav


client = TestClient(app)


def test_clamav_scan_clean_file(monkeypatch):
    def fake_scan_file(file_path, original_filename=None):
        return {
            "file": original_filename,
            "sha256": "a" * 64,
            "status": "clean",
            "signature": None,
            "stored": False,
        }

    monkeypatch.setattr(clamav, "scan_file", fake_scan_file)

    response = client.post(
        "/api/v1/scan/clamav",
        files={"file": ("clean.txt", b"harmless test content")},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "completed"
    assert response.json()["status"] != "infected"
    assert response.json()["file"] == "clean.txt"


def test_clamav_scan_infected_file(monkeypatch):
    def fake_scan_file(file_path, original_filename=None):
        return {
            "file": original_filename,
            "sha256": "b" * 64,
            "status": "infected",
            "signature": "Test-Malware",
            "stored": True,
        }

    monkeypatch.setattr(clamav, "scan_file", fake_scan_file)

    response = client.post(
        "/api/v1/scan/clamav",
        files={"file": ("infected.txt", b"mock infected content")},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "completed"
    assert response.json()["signature"] == "Test-Malware"
    assert response.json()["stored"] is True


def test_clamav_scan_rejects_large_upload():
    large_content = b"A" * (900 * 1024 + 1)

    response = client.post(
        "/api/v1/scan/clamav",
        files={"file": ("large.bin", large_content)},
    )

    assert response.status_code == 413


def test_clamav_scan_handles_scanner_error(monkeypatch):
    def fake_scan_file(file_path, original_filename=None):
        raise RuntimeError("Scanner unavailable")

    monkeypatch.setattr(clamav, "scan_file", fake_scan_file)

    response = client.post(
        "/api/v1/scan/clamav",
        files={"file": ("sample.txt", b"test content")},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "Scanner unavailable"