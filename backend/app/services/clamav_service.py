import hashlib
import shutil
import subprocess
from pathlib import Path

from app.adapters.clamav import normalize_clamav_event
from app.services.event_service import create_event


def scan_file(file_path: str, original_filename: str | None = None) -> dict:
    """Scan a file with ClamAV and store malware detections."""

    target = Path(file_path).expanduser().resolve()

    if not target.is_file():
        raise FileNotFoundError("Target file does not exist")

    if target.stat().st_size > 100 * 1024 * 1024:
        raise ValueError("File exceeds the 100 MB scan limit")

    scanner = shutil.which("clamscan")
    if not scanner:
        raise RuntimeError("ClamAV clamscan executable not found")

    display_name = (
        Path(original_filename).name if original_filename else target.name
    )

    file_hash = hashlib.sha256(target.read_bytes()).hexdigest()

    try:
        result = subprocess.run(
            [scanner, "--no-summary", str(target)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("ClamAV scan timed out") from exc

    output = result.stdout + result.stderr

    if result.returncode == 0:
        return {
            "file": display_name,
            "sha256": file_hash,
            "status": "clean",
            "signature": None,
            "stored": False,
        }

    if result.returncode == 1:
        detection_line = next(
            (line for line in output.splitlines() if " FOUND" in line),
            None,
        )

        if not detection_line:
            raise RuntimeError("ClamAV reported infection without a signature")

        signature = detection_line.rsplit(": ", 1)[-1].removesuffix(" FOUND")

        event = normalize_clamav_event(
            file_name=display_name,
            file_hash=file_hash,
            signature=signature,
        )

        fingerprint = hashlib.sha256(
            f"clamav:{file_hash}:{signature}".encode()
        ).hexdigest()

        stored = create_event(event, event_fingerprint=fingerprint)

        return {
            "file": display_name,
            "sha256": file_hash,
            "status": "infected",
            "signature": signature,
            "stored": stored is not None,
        }

    raise RuntimeError(f"ClamAV scan failed: {output.strip()}")