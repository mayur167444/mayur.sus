
import json

from app.db.database import get_connection
from app.schemas.normalized_event import NormalizedEvent


def create_event(
    event: NormalizedEvent,
    event_fingerprint: str | None = None,
):
    data = event.model_dump()

    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO events (
                source, event_type, severity, message,
                source_ip, destination_ip, hostname,
                timestamp, raw_event, event_fingerprint
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_fingerprint)
            WHERE event_fingerprint IS NOT NULL
            DO NOTHING
            """,
            (
                data["source"],
                data["event_type"],
                data["severity"],
                data["message"],
                data["source_ip"],
                data["destination_ip"],
                data["hostname"],
                data["timestamp"].isoformat(),
                json.dumps(data["raw_event"]),
                event_fingerprint,
            ),
        )

        if cursor.rowcount == 0:
            return None

        row = connection.execute(
            "SELECT * FROM events WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()

        result = dict(row)
        result["raw_event"] = json.loads(result["raw_event"])

        return result


def get_events(
    severity: str | None = None,
    source: str | None = None,
    limit: int = 100,
    offset: int = 0,
    query_name: str | None = None,
):
    query = "SELECT * FROM events"
    conditions = []
    params = []

    if severity:
        conditions.append("severity = ?")
        params.append(severity)

    if source:
        conditions.append("source = ?")
        params.append(source)

    if query_name:
        conditions.append("json_extract(raw_event, '$.name') = ?")
        params.append(query_name)

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?"
    params.extend([limit, max(0, offset)])

    with get_connection() as connection:
        rows = connection.execute(query, params).fetchall()

    events = []

    for row in rows:
        event = dict(row)
        event["raw_event"] = json.loads(event["raw_event"])
        events.append(event)

    return events


def count_events(
    severity: str | None = None,
    source: str | None = None,
    query_name: str | None = None,
):
    query = "SELECT COUNT(*) FROM events"
    conditions = []
    params = []

    if severity:
        conditions.append("severity = ?")
        params.append(severity)

    if source:
        conditions.append("source = ?")
        params.append(source)

    if query_name:
        conditions.append("json_extract(raw_event, '$.name') = ?")
        params.append(query_name)

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    with get_connection() as connection:
        return connection.execute(query, params).fetchone()[0]
