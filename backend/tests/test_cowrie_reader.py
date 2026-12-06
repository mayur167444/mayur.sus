
import json

import pytest

from app.services.cowrie_reader import read_cowrie_log_from_offset


def test_read_valid_cowrie_log(tmp_path):
    log_file = tmp_path / "cowrie.json"

    events = [
        {
            "eventid": "cowrie.login.failed",
            "src_ip": "192.168.1.100",
            "username": "root",
        },
        {
            "eventid": "cowrie.command.input",
            "src_ip": "192.168.1.101",
            "input": "whoami",
        },
    ]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events) + "\n",
        encoding="utf-8",
    )

    result = list(read_cowrie_log_from_offset(log_file))

    assert [event for event, _ in result] == events
    assert len(result) == 2


def test_skip_blank_lines(tmp_path):
    log_file = tmp_path / "cowrie.json"

    log_file.write_text(
        '{"eventid": "cowrie.login.failed"}\n\n'
        '{"eventid": "cowrie.session.connect"}\n',
        encoding="utf-8",
    )

    result = list(read_cowrie_log_from_offset(log_file))

    events = [event for event, _ in result if event is not None]

    assert len(events) == 2


def test_missing_log_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        list(read_cowrie_log_from_offset(tmp_path / "missing.json"))


def test_reject_invalid_json(tmp_path):
    log_file = tmp_path / "cowrie.json"
    log_file.write_text('{"eventid": invalid}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid JSON"):
        list(read_cowrie_log_from_offset(log_file))


def test_reject_non_object_json(tmp_path):
    log_file = tmp_path / "cowrie.json"
    log_file.write_text('"just a string"\n', encoding="utf-8")

    with pytest.raises(ValueError, match="JSON object"):
        list(read_cowrie_log_from_offset(log_file))


def test_reject_directory_path(tmp_path):
    with pytest.raises(ValueError, match="must be a file"):
        list(read_cowrie_log_from_offset(tmp_path))


def test_preserve_incomplete_trailing_json(tmp_path):
    log_file = tmp_path / "cowrie.json"

    log_file.write_text(
        '{"eventid": "cowrie.login.failed"}',
        encoding="utf-8",
    )

    result = list(read_cowrie_log_from_offset(log_file))

    assert result == []


def test_read_from_saved_offset(tmp_path):
    log_file = tmp_path / "cowrie.json"

    first = {"eventid": "cowrie.login.failed"}
    second = {"eventid": "cowrie.command.input"}

    first_line = json.dumps(first) + "\n"
    second_line = json.dumps(second) + "\n"

    log_file.write_text(first_line + second_line, encoding="utf-8")

    offset = len(first_line.encode("utf-8"))

    result = list(read_cowrie_log_from_offset(log_file, offset))

    assert len(result) == 1
    assert result[0][0] == second
