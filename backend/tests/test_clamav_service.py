import hashlib
import subprocess

import pytest

from app.services import clamav_service


def test_scan_file_rejects_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        clamav_service.scan_file(str(tmp_path / "missing.txt"))


def test_scan_file_rejects_file_over_100mb(tmp_path):
    target = tmp_path / "large.bin"
    with target.open("wb") as file:
        file.truncate(100 * 1024 * 1024 + 1)

    with pytest.raises(ValueError, match="100 MB"):
        clamav_service.scan_file(str(target))


def test_scan_file_clean(tmp_path, monkeypatch):
    target = tmp_path / "clean.txt"
    target.write_text("This is a harmless test file")

    monkeypatch.setattr(clamav_service.shutil, "which", lambda _: "/fake/clamscan")

    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(
            args[0], 0, stdout=f"{args[0][-1]}: OK", stderr=""
        )

    monkeypatch.setattr(clamav_service.subprocess, "run", fake_run)

    result = clamav_service.scan_file(str(target))

    assert result["status"] == "clean"
    assert result["stored"] is False
    assert result["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()


def test_scan_file_detects_malware(tmp_path, monkeypatch):
    target = tmp_path / "infected.txt"
    target.write_text("Harmless mock test content")

    captured_events = []

    monkeypatch.setattr(clamav_service.shutil, "which", lambda _: "/fake/clamscan")

    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(
            args[0],
            1,
            stdout=f"{args[0][-1]}: Eicar-Test-Signature FOUND",
            stderr="",
        )

    monkeypatch.setattr(clamav_service.subprocess, "run", fake_run)

    def fake_create_event(event, event_fingerprint=None):
        captured_events.append((event, event_fingerprint))
        return {"id": 1}

    monkeypatch.setattr(clamav_service, "create_event", fake_create_event)

    result = clamav_service.scan_file(str(target))

    assert result["status"] == "infected"
    assert result["signature"] == "Eicar-Test-Signature"
    assert result["stored"] is True
    assert len(captured_events) == 1
    assert captured_events[0][0].source == "clamav"
    assert captured_events[0][0].severity == "critical"


def test_scan_file_rejects_missing_scanner(tmp_path, monkeypatch):
    target = tmp_path / "sample.txt"
    target.write_text("test")

    monkeypatch.setattr(clamav_service.shutil, "which", lambda _: None)

    with pytest.raises(RuntimeError, match="not found"):
        clamav_service.scan_file(str(target))


def test_scan_file_handles_scanner_error(tmp_path, monkeypatch):
    target = tmp_path / "sample.txt"
    target.write_text("test")

    monkeypatch.setattr(clamav_service.shutil, "which", lambda _: "/fake/clamscan")

    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(
            args[0], 2, stdout="", stderr="Scanner error"
        )

    monkeypatch.setattr(clamav_service.subprocess, "run", fake_run)

    with pytest.raises(RuntimeError, match="Scanner error"):
        clamav_service.scan_file(str(target))