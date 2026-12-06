import hashlib

import pytest

from app.services import yara_service


@pytest.fixture
def yara_setup(tmp_path, monkeypatch):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()

    rule_file = rules_dir / "test_rule.yar"
    rule_file.write_text("""
        rule Test_Detection
        {
            meta:
                severity = "high"
            strings:
                $test = "MALICIOUS_TEST_STRING"
            condition:
                $test
        }
    """)

    monkeypatch.setattr(yara_service, "RULES_DIR", rules_dir)

    return tmp_path


def test_load_yara_rules_success(yara_setup):
    rules = yara_service.load_yara_rules()

    assert rules is not None


def test_load_yara_rules_empty_directory(tmp_path, monkeypatch):
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()

    monkeypatch.setattr(yara_service, "RULES_DIR", empty_dir)

    with pytest.raises(FileNotFoundError):
        yara_service.load_yara_rules()


def test_scan_file_rejects_missing_file(tmp_path):
    missing_file = tmp_path / "missing.txt"

    with pytest.raises(FileNotFoundError):
        yara_service.scan_file(str(missing_file))


def test_scan_file_rejects_file_over_100mb(tmp_path):
    large_file = tmp_path / "large.bin"

    with large_file.open("wb") as file:
        file.truncate(100 * 1024 * 1024 + 1)

    with pytest.raises(ValueError, match="100 MB"):
        yara_service.scan_file(str(large_file))


def test_scan_file_detects_rule(yara_setup, monkeypatch):
    target = yara_setup / "sample.txt"
    content = b"MALICIOUS_TEST_STRING"
    target.write_bytes(content)

    captured_events = []

    def fake_create_event(event, event_fingerprint=None):
        captured_events.append((event, event_fingerprint))
        return {"id": 1}

    monkeypatch.setattr(
        yara_service,
        "create_event",
        fake_create_event,
    )

    result = yara_service.scan_file(str(target))

    assert result["matches"] == 1
    assert result["stored"] == 1
    assert result["results"][0]["rule"] == "Test_Detection"
    assert len(captured_events) == 1


def test_scan_file_returns_correct_sha256(yara_setup, monkeypatch):
    target = yara_setup / "hash-test.txt"
    content = b"MALICIOUS_TEST_STRING"
    target.write_bytes(content)

    monkeypatch.setattr(
        yara_service,
        "create_event",
        lambda event, event_fingerprint=None: True,
    )

    result = yara_service.scan_file(str(target))

    expected_hash = hashlib.sha256(content).hexdigest()

    assert result["sha256"] == expected_hash
    assert result["results"][0]["sha256"] == expected_hash


def test_scan_file_ignores_harmless_content(yara_setup, monkeypatch):
    target = yara_setup / "normal.txt"
    target.write_text("This is harmless content.")

    monkeypatch.setattr(
        yara_service,
        "create_event",
        lambda event, event_fingerprint=None: True,
    )

    result = yara_service.scan_file(str(target))

    assert result["matches"] == 0
    assert result["stored"] == 0
    assert result["results"] == []


def test_scan_file_uses_original_filename(yara_setup, monkeypatch):
    target = yara_setup / "temporary-upload"
    target.write_bytes(b"MALICIOUS_TEST_STRING")

    captured_events = []

    def fake_create_event(event, event_fingerprint=None):
        captured_events.append(event)
        return True

    monkeypatch.setattr(
        yara_service,
        "create_event",
        fake_create_event,
    )

    yara_service.scan_file(
        str(target),
        original_filename="original-sample.txt",
    )

    assert captured_events[0].raw_event["file_name"] == "original-sample.txt"