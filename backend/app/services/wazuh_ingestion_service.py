import hashlib
import json

from pathlib import Path

from app.adapters.wazuh import normalize_wazuh_event
from app.services.event_service import create_event
from app.services.ingestion_state_service import (
    get_file_offset,
    update_file_offset,
)
from app.services.wazuh_reader import read_wazuh_log_from_offset


def generate_wazuh_fingerprint(raw_event: dict) -> str:
    """Generate a stable SHA-256 fingerprint for a Wazuh alert."""

    canonical_event = json.dumps(
        raw_event,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    return hashlib.sha256(
        canonical_event.encode("utf-8")
    ).hexdigest()


def ingest_wazuh_log(log_path: str | Path) -> dict[str, int]:
    """Read and store only new Wazuh alerts."""

    path = Path(log_path)
    file_path = str(path)

    processed = 0
    stored = 0
    duplicates = 0
    failed = 0

    offset = get_file_offset("wazuh", file_path)

    # Handle log truncation or rotation.
    if path.exists() and path.stat().st_size < offset:
        offset = 0

    for raw_event, next_offset in read_wazuh_log_from_offset(
        path,
        offset,
    ):
        if raw_event is None:
            update_file_offset("wazuh", file_path, next_offset)
            continue

        processed += 1

        try:
            normalized_event = normalize_wazuh_event(raw_event)
            fingerprint = generate_wazuh_fingerprint(raw_event)

            result = create_event(
                normalized_event,
                event_fingerprint=fingerprint,
            )

            if result is None:
                duplicates += 1
            else:
                stored += 1

        except (ValueError, TypeError):
            failed += 1
            break

        update_file_offset("wazuh", file_path, next_offset)

    return {
        "processed": processed,
        "stored": stored,
        "duplicates": duplicates,
        "failed": failed,
    }
