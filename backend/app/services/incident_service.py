import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from app.db.database import get_connection


VALID_STATUSES = {"open", "investigating", "resolved"}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _parse_timestamp(value):
    parsed = datetime.fromisoformat(value)

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def _event_dict(row):
    event = dict(row)
    event["raw_event"] = json.loads(event["raw_event"])
    return event


def _incident_details(connection, incident_id):
    row = connection.execute(
        "SELECT * FROM incidents WHERE id = ?",
        (incident_id,),
    ).fetchone()

    if row is None:
        return None

    incident = dict(row)
    event_rows = connection.execute(
        """
        SELECT events.*
        FROM events
        JOIN incident_events
            ON incident_events.event_id = events.id
        WHERE incident_events.incident_id = ?
        ORDER BY events.timestamp ASC, events.id ASC
        """,
        (incident_id,),
    ).fetchall()

    incident["events"] = [_event_dict(event) for event in event_rows]
    incident["event_count"] = len(incident["events"])
    return incident


def correlate_events(window_minutes=15):
    if not 1 <= window_minutes <= 1440:
        raise ValueError("window_minutes must be between 1 and 1440")

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT events.*
            FROM events
            WHERE events.severity IN ('high', 'critical')
              AND events.source_ip IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1
                  FROM incident_events
                  WHERE incident_events.event_id = events.id
              )
            ORDER BY events.source_ip, events.timestamp, events.id
            """
        ).fetchall()

        by_ip = defaultdict(list)

        for row in rows:
            event = dict(row)
            try:
                event["_parsed_timestamp"] = _parse_timestamp(
                    event["timestamp"]
                )
            except (TypeError, ValueError):
                continue

            by_ip[event["source_ip"]].append(event)

        created_ids = []
        window = timedelta(minutes=window_minutes)

        for source_ip, events in by_ip.items():
            groups = []
            current_group = []

            for event in events:
                if not current_group:
                    current_group = [event]
                    continue

                gap = (
                    event["_parsed_timestamp"]
                    - current_group[-1]["_parsed_timestamp"]
                )

                if gap <= window:
                    current_group.append(event)
                else:
                    if len(current_group) >= 2:
                        groups.append(current_group)
                    current_group = [event]

            if len(current_group) >= 2:
                groups.append(current_group)

            for group in groups:
                severity = max(
                    (event["severity"] for event in group),
                    key=lambda value: SEVERITY_RANK[value],
                )
                sources = sorted({event["source"] for event in group})
                first_seen = min(
                    event["timestamp"] for event in group
                )
                last_seen = max(
                    event["timestamp"] for event in group
                )

                cursor = connection.execute(
                    """
                    INSERT INTO incidents (
                        title, description, severity, status,
                        source_ip, first_seen, last_seen
                    )
                    VALUES (?, ?, ?, 'open', ?, ?, ?)
                    """,
                    (
                        f"Multiple security alerts from {source_ip}",
                        (
                            f"{len(group)} related high/critical events "
                            f"from {source_ip}. Sources: "
                            f"{', '.join(sources)}."
                        ),
                        severity,
                        source_ip,
                        first_seen,
                        last_seen,
                    ),
                )

                incident_id = cursor.lastrowid

                connection.executemany(
                    """
                    INSERT INTO incident_events (incident_id, event_id)
                    VALUES (?, ?)
                    """,
                    [
                        (incident_id, event["id"])
                        for event in group
                    ],
                )

                created_ids.append(incident_id)

        return {
            "created_count": len(created_ids),
            "incident_ids": created_ids,
            "window_minutes": window_minutes,
        }


def get_incidents(status=None, limit=100):
    if status is not None and status not in VALID_STATUSES:
        raise ValueError("Invalid incident status")

    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")

    query = """
        SELECT incidents.*,
               COUNT(incident_events.event_id) AS event_count
        FROM incidents
        LEFT JOIN incident_events
            ON incident_events.incident_id = incidents.id
    """
    params = []

    if status:
        query += " WHERE incidents.status = ?"
        params.append(status)

    query += """
        GROUP BY incidents.id
        ORDER BY incidents.updated_at DESC, incidents.id DESC
        LIMIT ?
    """
    params.append(limit)

    with get_connection() as connection:
        rows = connection.execute(query, params).fetchall()

    return [dict(row) for row in rows]


def get_incident(incident_id):
    with get_connection() as connection:
        return _incident_details(connection, incident_id)


def update_incident_status(incident_id, status):
    if status not in VALID_STATUSES:
        raise ValueError("Status must be open, investigating, or resolved")

    with get_connection() as connection:
        cursor = connection.execute(
            """
            UPDATE incidents
            SET status = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                status,
                datetime.now(timezone.utc).isoformat(),
                incident_id,
            ),
        )

        if cursor.rowcount == 0:
            return None

        return _incident_details(connection, incident_id)
