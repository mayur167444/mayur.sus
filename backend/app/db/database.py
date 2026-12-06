
import sqlite3
from contextlib import contextmanager
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
DATABASE_PATH = BASE_DIR / "mayur_sus.db"


@contextmanager
def get_connection():
    connection = sqlite3.connect(DATABASE_PATH, timeout=10.0)

    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        yield connection
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database():
    with get_connection() as connection:
        connection.execute("PRAGMA journal_mode = WAL")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                hostname TEXT,
                timestamp TEXT NOT NULL,
                raw_event TEXT NOT NULL DEFAULT '{}',
                event_fingerprint TEXT
            )
        """)

        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(events)"
            ).fetchall()
        }

        if "destination_ip" not in columns:
            connection.execute("""
                ALTER TABLE events
                ADD COLUMN destination_ip TEXT
            """)

        if "event_fingerprint" not in columns:
            connection.execute("""
                ALTER TABLE events
                ADD COLUMN event_fingerprint TEXT
            """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_timestamp
            ON events(timestamp)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_severity
            ON events(severity)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_source
            ON events(source)
        """)

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_events_fingerprint
            ON events(event_fingerprint)
            WHERE event_fingerprint IS NOT NULL
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS ingestion_state (
                source TEXT PRIMARY KEY,
                file_path TEXT NOT NULL,
                file_offset INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        ingestion_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(ingestion_state)"
            ).fetchall()
        }

        if "file_device" not in ingestion_columns:
            connection.execute("""
                ALTER TABLE ingestion_state
                ADD COLUMN file_device INTEGER
            """)

        if "file_inode" not in ingestion_columns:
            connection.execute("""
                ALTER TABLE ingestion_state
                ADD COLUMN file_inode INTEGER
            """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL CHECK (
                    severity IN ('low', 'medium', 'high', 'critical')
                ),
                status TEXT NOT NULL DEFAULT 'open' CHECK (
                    status IN ('open', 'investigating', 'resolved')
                ),
                source_ip TEXT,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_events (
                incident_id INTEGER NOT NULL,
                event_id INTEGER NOT NULL,
                linked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (incident_id, event_id),
                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id) ON DELETE CASCADE,
                FOREIGN KEY (event_id)
                    REFERENCES events(id) ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incidents_status
            ON incidents(status)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incidents_source_ip
            ON incidents(source_ip)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incident_events_event
            ON incident_events(event_id)
        """)


def backup_database(destination: str | Path) -> Path:
    """Create a consistent SQLite database backup."""
    destination_path = Path(destination).expanduser().resolve()
    destination_path.parent.mkdir(parents=True, exist_ok=True)

    if destination_path == DATABASE_PATH.resolve():
        raise ValueError("Backup destination cannot be the active database.")

    with get_connection() as source_connection:
        backup_connection = sqlite3.connect(destination_path, timeout=10.0)
        try:
            source_connection.backup(backup_connection)
        finally:
            backup_connection.close()

    return destination_path
