import json

import pytest

from app.services.wazuh_reader import read_wazuh_log_from_offset


def test_read_valid_wazuh_log(tmp_path):
    log_file = tmp_path / "alerts.json"
    events = [
        {"rule": {"id": "5710", "level": 10}},
        {"rule": {"id": "5503", "level": 5}},
    ]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events) + "\n",
        encoding="utf-8",
    )

    result = list(read_wazuh_log_from_offset(log_file))

    assert [item[0] for item in result] == events
    assert len(result) == 2
    assert result[0][1] < result[1][1]


def test_skip_blank_lines_and_advance_offset(tmp_path):
    log_file = tmp_path / "alerts.json"
    log_file.write_text(
        '{"rule": {"id": "1000"}}\n\n'
        '{"rule": {"id": "1001"}}\n',
        encoding="utf-8",
    )

    result = list(read_wazuh_log_from_offset(log_file))

    assert result[0][0]["rule"]["id"] == "1000"
    assert result[1] == (None, len('{"rule": {"id": "1000"}}\n'.encode()) + 1)
    assert result[2][0]["rule"]["id"] == "1001"


def test_preserve_incomplete_trailing_json(tmp_path):
    log_file = tmp_path / "alerts.json"
    complete = '{"rule": {"id": "1000"}}\n'
    incomplete = '{"rule": {"id": "1001"'

    log_file.write_text(complete + incomplete, encoding="utf-8")

    result = list(read_wazuh_log_from_offset(log_file))

    assert len(result) == 1
    assert result[0][0]["rule"]["id"] == "1000"
    assert result[0][1] == len(complete.encode())


def test_resume_reading_from_byte_offset(tmp_path):
    log_file = tmp_path / "alerts.json"
    first = '{"rule": {"id": "1000"}}\n'
    second = '{"rule": {"id": "1001"}}\n'
    log_file.write_text(first + second, encoding="utf-8")

    result = list(
        read_wazuh_log_from_offset(
            log_file,
            offset=len(first.encode()),
        )
    )

    assert len(result) == 1
    assert result[0][0]["rule"]["id"] == "1001"


def test_missing_wazuh_log(tmp_path):
    with pytest.raises(FileNotFoundError):
        list(read_wazuh_log_from_offset(tmp_path / "missing.json"))


def test_reject_invalid_json(tmp_path):
    log_file = tmp_path / "alerts.json"
    log_file.write_text('{"rule": invalid}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid JSON"):
        list(read_wazuh_log_from_offset(log_file))


def test_reject_non_object_json(tmp_path):
    log_file = tmp_path / "alerts.json"
    log_file.write_text('"just a string"\n', encoding="utf-8")

    with pytest.raises(ValueError, match="JSON object"):
        list(read_wazuh_log_from_offset(log_file))


def test_reject_directory_path(tmp_path):
    with pytest.raises(ValueError, match="must be a file"):
        list(read_wazuh_log_from_offset(tmp_path))
