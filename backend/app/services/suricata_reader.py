
import json
from pathlib import Path
from typing import Any, Iterator


def read_eve_log(
    log_path: str | Path,
) -> Iterator[dict[str, Any]]:
    """Read Suricata EVE JSON log entries one line at a time."""

    path = Path(log_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Suricata EVE log not found: {path}"
        )

    if not path.is_file():
        raise ValueError("Suricata EVE path must be a file")

    with path.open("r", encoding="utf-8") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            line = line.strip()

            if not line:
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON on line {line_number}"
                ) from error

            if not isinstance(event, dict):
                raise ValueError(
                    f"Expected JSON object on line {line_number}"
                )

            yield event


MAX_EVE_LINE_SIZE = 1024 * 1024


def read_eve_log_from_offset(
    log_path: str | Path,
    offset: int = 0,
) -> Iterator[tuple[dict[str, Any] | None, int]]:
    """Read complete EVE JSON lines starting from a byte offset."""
    path = Path(log_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Suricata EVE log not found: {path}"
        )

    if not path.is_file():
        raise ValueError("Suricata EVE path must be a file")

    with path.open("rb") as log_file:
        log_file.seek(offset)
        line_number = 0

        while True:
            raw_line = log_file.readline(MAX_EVE_LINE_SIZE + 1)

            if not raw_line:
                break

            line_number += 1
            is_complete_line = raw_line.endswith(b"\n")
            current_offset = log_file.tell()

            if len(raw_line) > MAX_EVE_LINE_SIZE:
                raise ValueError(
                    f"Suricata EVE line exceeds maximum size "
                    f"of {MAX_EVE_LINE_SIZE} bytes"
                )

            try:
                line = raw_line.decode("utf-8").strip()
            except UnicodeDecodeError as error:
                if not is_complete_line:
                    break
                raise ValueError(
                    f"Invalid UTF-8 on incremental line {line_number}"
                ) from error

            if not line:
                if is_complete_line:
                    yield None, current_offset
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                if not is_complete_line:
                    break
                raise ValueError(
                    f"Invalid JSON on incremental line {line_number}"
                ) from error

            if not isinstance(event, dict):
                raise ValueError(
                    f"Expected JSON object on incremental line {line_number}"
                )

            yield event, current_offset
