import hashlib
import json
import logging
from pathlib import Path

from app.adapters.suricata import normalize_suricata_event
from app.services.event_service import create_event
from app.services.ingestion_state_service import (
    get_file_state,
    update_file_offset,
)
from app.services.suricata_reader import read_eve_log_from_offset


logger = logging.getLogger(__name__)


def generate_event_fingerprint(raw_event: dict) -> str:
    """Generate a stable SHA-256 fingerprint for an EVE event."""
    canonical_event = json.dumps(
        raw_event,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical_event.encode("utf-8")).hexdigest()


def ingest_suricata_log(log_path: str | Path) -> dict[str, int]:
    """Read and store only new Suricata EVE events."""
    path = Path(log_path)
    file_path = str(path)

    processed = 0
    stored = 0
    duplicates = 0
    failed = 0

    if not path.exists():
        return {
            "processed": 0,
            "stored": 0,
            "duplicates": 0,
            "failed": 0,
        }

    stat = path.stat()
    file_device = stat.st_dev
    file_inode = stat.st_ino

    previous_state = get_file_state("suricata", file_path)
    offset = previous_state["file_offset"] if previous_state else 0

    if previous_state:
        identity_changed = (
            previous_state["file_device"] != file_device
            or previous_state["file_inode"] != file_inode
        )
        file_truncated = stat.st_size < offset

        if identity_changed or file_truncated:
            offset = 0

    for raw_event, next_offset in read_eve_log_from_offset(path, offset):
        if raw_event is None:
            update_file_offset(
                "suricata",
                file_path,
                next_offset,
                file_device,
                file_inode,
            )
            continue

        processed += 1

        try:
            normalized_event = normalize_suricata_event(raw_event)
        except (ValueError, TypeError):
            failed += 1
            update_file_offset(
                "suricata",
                file_path,
                next_offset,
                file_device,
                file_inode,
            )
            continue

        try:
            fingerprint = generate_event_fingerprint(raw_event)
            result = create_event(
                normalized_event,
                event_fingerprint=fingerprint,
            )
        except Exception:
            logger.exception("Suricata event storage failed")
            failed += 1
            break

        if result is None:
            duplicates += 1
        else:
            stored += 1

        update_file_offset(
            "suricata",
            file_path,
            next_offset,
            file_device,
            file_inode,
        )

    return {
        "processed": processed,
        "stored": stored,
        "duplicates": duplicates,
        "failed": failed,
    }
