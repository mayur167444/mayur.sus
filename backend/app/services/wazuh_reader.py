import json

from pathlib import Path
from typing import Any, Iterator


def read_wazuh_log_from_offset(
    log_path: str | Path,
    offset: int = 0,
) -> Iterator[tuple[dict[str, Any] | None, int]]:
    """Read complete newline-terminated Wazuh JSON alert lines."""

    path = Path(log_path)

    if not path.exists():
        raise FileNotFoundError(f"Wazuh alert log not found: {path}")

    if not path.is_file():
        raise ValueError("Wazuh alert log path must be a file")

    with path.open("rb") as log_file:
        log_file.seek(offset)

        for line_number, raw_line in enumerate(log_file, start=1):
            if not raw_line.endswith(b"\n"):
                break

            current_offset = log_file.tell()

            try:
                line = raw_line.decode("utf-8").strip()
            except UnicodeDecodeError as error:
                raise ValueError(
                    f"Invalid UTF-8 on Wazuh line {line_number}"
                ) from error

            if not line:
                yield None, current_offset
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON on Wazuh line {line_number}"
                ) from error

            if not isinstance(event, dict):
                raise ValueError(
                    f"Expected JSON object on Wazuh line {line_number}"
                )

            yield event, current_offset
