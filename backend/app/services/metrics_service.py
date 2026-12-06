from app.db.database import get_connection


SEVERITIES = ["critical", "high", "medium", "low", "info"]


def get_dashboard_metrics():
    with get_connection() as connection:
        total = connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        severity_rows = connection.execute(
            """
            SELECT severity, COUNT(*) AS count
            FROM events
            GROUP BY severity
            """
        ).fetchall()

        source_rows = connection.execute(
            """
            SELECT source, COUNT(*) AS count
            FROM events
            GROUP BY source
            ORDER BY count DESC
            """
        ).fetchall()

    severity_counts = {severity: 0 for severity in SEVERITIES}

    for row in severity_rows:
        severity_counts[row["severity"]] = row["count"]

    source_counts = {
        row["source"]: row["count"]
        for row in source_rows
    }

    return {
        "total_events": total,
        "severity_counts": severity_counts,
        "source_counts": source_counts,
    }
