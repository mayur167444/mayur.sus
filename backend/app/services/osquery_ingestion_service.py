import hashlib
import json
import socket

from app.adapters.osquery import normalize_osquery_event
from app.services.event_service import create_event
from app.services.osquery_service import run_osquery_query


def ingest_osquery_results(query_name: str) -> dict:
    results = run_osquery_query(query_name)
    hostname = socket.gethostname()
    stored = 0

    for row in results:
        raw_event = {
            "action": "snapshot",
            "name": query_name,
            "hostIdentifier": hostname,
            "result": row,
        }

        event = normalize_osquery_event(raw_event)
        fingerprint_data = json.dumps(
            raw_event, sort_keys=True
        ).encode("utf-8")
        fingerprint = hashlib.sha256(fingerprint_data).hexdigest()

        if create_event(event, event_fingerprint=fingerprint):
            stored += 1

    return {
        "query": query_name,
        "results_count": len(results),
        "events_stored": stored,
    }
