
import json
from pathlib import Path
from typing import Any, Iterator


def read_snort_log(
    log_path: str | Path,
) -> Iterator[dict[str, Any]]:
    """Read Snort JSON alert records, skipping non-JSON log lines."""

    path = Path(log_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Snort log not found: {path}"
        )

    if not path.is_file():
        raise ValueError(
            f"Snort log path is not a file: {path}"
        )

    with path.open("r", encoding="utf-8") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            line = line.strip()

            if not line:
                continue

            # Snort alert JSON records are objects starting with '{'.
            # Skip startup messages and module listings.
            if not line.startswith(("{", "[")):
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON at line {line_number}: {error}"
                ) from error

            if not isinstance(event, dict):
                raise ValueError(
                    f"Expected JSON object at line {line_number}"
                )

            yield event


def read_snort_log_from_offset(
    log_path: str | Path,
    offset: int = 0,
) -> Iterator[tuple[dict[str, Any] | None, int]]:
    """Read complete Snort JSON lines starting from a byte offset."""

    path = Path(log_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Snort log not found: {path}"
        )

    if not path.is_file():
        raise ValueError(
            f"Snort log path is not a file: {path}"
        )

    with path.open("rb") as log_file:
        log_file.seek(offset)

        for line_number, raw_line in enumerate(log_file, start=1):
            is_complete_line = raw_line.endswith(b"\n")
            current_offset = log_file.tell()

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

            # Ignore Snort startup messages and non-JSON lines.
            if not line.startswith(("{", "[")):
                if is_complete_line:
                    yield None, current_offset
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                if not is_complete_line:
                    break

                raise ValueError(
                    f"Invalid JSON on incremental line {line_number}: {error}"
                ) from error

            if not isinstance(event, dict):
                raise ValueError(
                    f"Expected JSON object on incremental line {line_number}"
                )

            yield event, current_offset
