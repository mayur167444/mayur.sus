
import json

import pytest

from app.services.snort_reader import (
    read_snort_log,
    read_snort_log_from_offset,
)


def test_read_valid_snort_log(tmp_path):
    log_file = tmp_path / "alert_json.txt"

    events = [
        {
            "timestamp": "11/28-19:34:34.738269",
            "proto": "ICMP",
            "src_ap": "172.26.237.71:0",
            "dst_ap": "1.1.1.1:0",
            "rule": "1:1000001:1",
            "action": "allow",
        },
        {
            "timestamp": "11/28-19:34:35.739951",
            "proto": "TCP",
            "src_ap": "192.168.1.10:443",
            "dst_ap": "8.8.8.8:80",
            "rule": "1:1000002:1",
            "action": "allow",
        },
    ]

    log_file.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8",
    )

    result = list(read_snort_log(log_file))

    assert result == events
    assert len(result) == 2


def test_skip_snort_startup_logs(tmp_path):
    log_file = tmp_path / "alert_json.txt"

    log_file.write_text(
        'Loading snort.lua:\n'
        'Commencing packet processing\n'
        '{"proto": "ICMP", "rule": "1:1000001:1"}\n'
        'Snort exiting\n',
        encoding="utf-8",
    )

    result = list(read_snort_log(log_file))

    assert len(result) == 1
    assert result[0]["proto"] == "ICMP"


def test_skip_blank_lines(tmp_path):
    log_file = tmp_path / "alert_json.txt"

    log_file.write_text(
        '\n{"proto": "ICMP", "rule": "1:1000001:1"}\n\n',
        encoding="utf-8",
    )

    result = list(read_snort_log(log_file))

    assert len(result) == 1


def test_missing_snort_log(tmp_path):
    with pytest.raises(FileNotFoundError):
        list(read_snort_log(tmp_path / "missing.txt"))


def test_reject_invalid_json(tmp_path):
    log_file = tmp_path / "alert_json.txt"

    log_file.write_text(
        '{"proto": "ICMP"\n',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="line 1"):
        list(read_snort_log(log_file))


def test_reject_non_object_json(tmp_path):
    log_file = tmp_path / "alert_json.txt"

    log_file.write_text(
        '{"proto": "ICMP"}\n'
        '["not", "an", "object"]\n',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="JSON object"):
        list(read_snort_log(log_file))


def test_reject_directory_path(tmp_path):
    with pytest.raises(ValueError, match="not a file"):
        list(read_snort_log(tmp_path))

def test_read_snort_log_from_offset(tmp_path):
    log_file = tmp_path / "alert_json.txt"

    first_event = {
        "proto": "ICMP",
        "rule": "1:1000001:1",
    }
    second_event = {
        "proto": "TCP",
        "rule": "1:1000002:1",
    }

    first_line = json.dumps(first_event) + "\n"
    second_line = json.dumps(second_event) + "\n"

    log_file.write_text(
        first_line + second_line,
        encoding="utf-8",
    )

    offset = len(first_line.encode("utf-8"))

    result = list(
        read_snort_log_from_offset(log_file, offset)
    )

    assert result == [
        (second_event, len((first_line + second_line).encode("utf-8")))
    ]


def test_skip_startup_logs_from_offset(tmp_path):
    log_file = tmp_path / "alert_json.txt"

    event = {
        "proto": "ICMP",
        "rule": "1:1000001:1",
    }

    content = (
        "Loading snort.lua:\n"
        + json.dumps(event)
        + "\n"
    )

    log_file.write_text(content, encoding="utf-8")

    result = list(read_snort_log_from_offset(log_file))

    assert len(result) == 2
    assert result[0] == (None, len("Loading snort.lua:\n".encode("utf-8")))
    assert result[1][0] == event


def test_keep_incomplete_trailing_json_for_next_run(tmp_path):
    log_file = tmp_path / "alert_json.txt"

    complete_event = {
        "proto": "ICMP",
        "rule": "1:1000001:1",
    }

    complete_line = json.dumps(complete_event) + "\n"
    incomplete_line = '{"proto": "TCP"'

    log_file.write_text(
        complete_line + incomplete_line,
        encoding="utf-8",
    )

    result = list(read_snort_log_from_offset(log_file))

    assert len(result) == 1
    assert result[0][0] == complete_event
    assert result[0][1] == len(complete_line.encode("utf-8"))


def test_reject_invalid_complete_json_from_offset(tmp_path):
    log_file = tmp_path / "alert_json.txt"

    log_file.write_text(
        '{"proto": invalid}\n',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Invalid JSON"):
        list(read_snort_log_from_offset(log_file))

