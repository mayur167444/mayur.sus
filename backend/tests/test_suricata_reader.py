
import json

import pytest

from app.services.suricata_reader import (
    read_eve_log,
    read_eve_log_from_offset,
)


def test_read_valid_eve_log(tmp_path):
    log_file = tmp_path / "eve.json"

    events = [
        {
            "event_type": "alert",
            "src_ip": "192.168.1.100",
            "alert": {
                "signature": "Test alert",
                "severity": 1,
            },
        },
        {
            "event_type": "dns",
            "src_ip": "192.168.1.101",
        },
    ]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8",
    )

    result = list(read_eve_log(log_file))

    assert result == events
    assert len(result) == 2


def test_skip_blank_lines(tmp_path):
    log_file = tmp_path / "eve.json"

    log_file.write_text(
        '{"event_type": "alert"}\n\n{"event_type": "dns"}\n',
        encoding="utf-8",
    )

    result = list(read_eve_log(log_file))

    assert len(result) == 2


def test_missing_log_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        list(read_eve_log(tmp_path / "missing.json"))


def test_reject_invalid_json(tmp_path):
    log_file = tmp_path / "eve.json"
    log_file.write_text('{"event_type": "alert"\n', encoding="utf-8")

    with pytest.raises(ValueError, match="line 1"):
        list(read_eve_log(log_file))


def test_reject_non_object_json(tmp_path):
    log_file = tmp_path / "eve.json"
    log_file.write_text('"just a string"\n', encoding="utf-8")

    with pytest.raises(ValueError, match="JSON object"):
        list(read_eve_log(log_file))


def test_reject_directory_path(tmp_path):
    with pytest.raises(ValueError, match="must be a file"):
        list(read_eve_log(tmp_path))



def test_incremental_reader_returns_event_and_byte_offset(tmp_path):
    log_file = tmp_path / "eve.json"
    event = {"event_type": "dns", "src_ip": "192.168.1.10"}
    content = json.dumps(event) + "\n"
    log_file.write_text(content, encoding="utf-8")

    result = list(read_eve_log_from_offset(log_file))

    assert result == [(event, len(content.encode("utf-8")))]


def test_incremental_reader_preserves_incomplete_trailing_line(tmp_path):
    log_file = tmp_path / "eve.json"
    log_file.write_text('{"event_type": "dns"', encoding="utf-8")

    assert list(read_eve_log_from_offset(log_file)) == []


def test_incremental_reader_rejects_oversized_line(tmp_path):
    log_file = tmp_path / "eve.json"
    event = {"event_type": "dns", "padding": "a" * (1024 * 1024)}
    log_file.write_text(json.dumps(event) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="maximum"):
        list(read_eve_log_from_offset(log_file))
