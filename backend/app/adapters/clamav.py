from app.schemas.normalized_event import NormalizedEvent
from app.services.normalization_service import normalize_event


def normalize_clamav_event(
    file_name: str,
    file_hash: str,
    signature: str,
) -> NormalizedEvent:
    """Convert a ClamAV malware detection into a normalized SOC event."""

    if not file_name or not file_hash or not signature:
        raise ValueError("File name, SHA-256 and signature are required")

    return normalize_event(
        source="clamav",
        event_type="CLAMAV_DETECTION",
        severity="critical",
        message=f"ClamAV detected '{signature}' in file '{file_name}'",
        raw_event={
            "engine": "ClamAV",
            "file_name": file_name,
            "sha256": file_hash,
            "signature": signature,
        },
    )