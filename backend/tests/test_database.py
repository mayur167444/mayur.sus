import sqlite3

import pytest

from app.db import database


def test_database_backup_preserves_events(tmp_path, monkeypatch):
    source_db = tmp_path / "source.db"
    backup_db = tmp_path / "backup" / "backup.db"

    monkeypatch.setattr(database, "DATABASE_PATH", source_db)
    database.initialize_database()

    with database.get_connection() as connection:
        connection.execute(
            """
            INSERT INTO events (
                source, event_type, severity, message, timestamp
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "suricata",
                "BACKUP_TEST",
                "high",
                "Backup verification event",
                "2026-12-06T00:00:00",
            ),
        )

    result = database.backup_database(backup_db)

    assert result == backup_db.resolve()
    assert backup_db.exists()

    with sqlite3.connect(backup_db) as connection:
        row = connection.execute(
            "SELECT event_type, message FROM events"
        ).fetchone()

    assert row == ("BACKUP_TEST", "Backup verification event")


def test_database_backup_rejects_active_database(tmp_path, monkeypatch):
    source_db = tmp_path / "source.db"

    monkeypatch.setattr(database, "DATABASE_PATH", source_db)
    database.initialize_database()

    with pytest.raises(ValueError, match="cannot be the active database"):
        database.backup_database(source_db)


def test_database_backup_can_be_restored(tmp_path, monkeypatch):
    source_db = tmp_path / "source.db"
    backup_db = tmp_path / "backup.db"
    restored_db = tmp_path / "restored.db"

    monkeypatch.setattr(database, "DATABASE_PATH", source_db)
    database.initialize_database()

    with database.get_connection() as connection:
        connection.execute(
            """
            INSERT INTO events (
                source, event_type, severity, message, timestamp
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "suricata",
                "RESTORE_TEST",
                "critical",
                "Restoration verification event",
                "2026-12-06T00:00:00",
            ),
        )

    database.backup_database(backup_db)

    with sqlite3.connect(backup_db) as backup_connection:
        with sqlite3.connect(restored_db) as restored_connection:
            backup_connection.backup(restored_connection)

    with sqlite3.connect(restored_db) as connection:
        integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        event = connection.execute(
            "SELECT event_type, message FROM events"
        ).fetchone()

    assert integrity == "ok"
    assert event == (
        "RESTORE_TEST",
        "Restoration verification event",
    )
