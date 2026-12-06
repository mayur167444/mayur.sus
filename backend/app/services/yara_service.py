
import hashlib
from pathlib import Path

import yara

from app.schemas.normalized_event import NormalizedEvent
from app.services.event_service import create_event


RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "yara"



def load_yara_rules():
    """Load built-in and custom YARA rules."""

    rule_files = {}

    for rules_dir in (RULES_DIR, RULES_DIR / "custom"):
        for path in rules_dir.glob("*.yar"):
            rule_files[path.stem] = str(path)

    if not rule_files:
        raise FileNotFoundError(
            f"No YARA rules found in {RULES_DIR}"
        )

    return yara.compile(filepaths=rule_files)

def validate_yara_rule(rule_content: str) -> dict:
    """Validate YARA rule syntax without saving or executing the rule."""

    if not rule_content.strip():
        return {
            "valid": False,
            "error": "Rule content cannot be empty",
        }

    try:
        yara.compile(source=rule_content)
        return {
            "valid": True,
            "error": None,
        }
    except yara.SyntaxError as error:
        return {
            "valid": False,
            "error": str(error),
        }



def scan_file(file_path: str, original_filename: str | None = None) -> dict:
    """Scan a file and store every YARA match as a normalized event."""

    target = Path(file_path).expanduser().resolve()

    if not target.is_file():
        raise FileNotFoundError("Target file does not exist")

    if target.stat().st_size > 100 * 1024 * 1024:
        raise ValueError("File exceeds the 100 MB scan limit")

    display_name = Path(original_filename).name if original_filename else target.name

    rules = load_yara_rules()
    matches = rules.match(str(target))

    file_hash = hashlib.sha256(target.read_bytes()).hexdigest()
    results = []

    for match in matches:
        rule_name = match.rule
        fingerprint = hashlib.sha256(
            f"yara:{file_hash}:{rule_name}".encode()
        ).hexdigest()

        event = NormalizedEvent(
            source="yara",
            event_type="YARA_MATCH",
            severity="critical",
            message=f"YARA rule '{rule_name}' matched file '{display_name}'",
            raw_event={
                "rule": rule_name,
                "file_name": display_name,
                "sha256": file_hash,
                "tags": list(match.tags),
                "meta": dict(match.meta),
            },
        )

        stored = create_event(event, event_fingerprint=fingerprint)

        results.append({
            "rule": rule_name,
            "stored": stored is not None,
            "sha256": file_hash,
        })

    return {
        "file": display_name,
        "sha256": file_hash,
        "matches": len(matches),
        "stored": sum(item["stored"] for item in results),
        "results": results,
    }
