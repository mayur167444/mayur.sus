from app.db.database import get_connection


def get_file_offset(source: str, file_path: str) -> int:
    """Get the last processed file offset."""

    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT file_offset
            FROM ingestion_state
            WHERE source = ? AND file_path = ?
            """,
            (source, file_path),
        ).fetchone()

    return row["file_offset"] if row else 0


def get_file_state(source: str, file_path: str):
    """Get saved offset and filesystem identity."""

    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT file_offset, file_device, file_inode
            FROM ingestion_state
            WHERE source = ? AND file_path = ?
            """,
            (source, file_path),
        ).fetchone()

    return dict(row) if row else None


def update_file_offset(
    source: str,
    file_path: str,
    file_offset: int,
    file_device: int | None = None,
    file_inode: int | None = None,
) -> None:
    """Save the processed offset and optional file identity."""

    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO ingestion_state (
                source,
                file_path,
                file_offset,
                file_device,
                file_inode,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(source) DO UPDATE SET
                file_path = excluded.file_path,
                file_offset = excluded.file_offset,
                file_device = excluded.file_device,
                file_inode = excluded.file_inode,
                updated_at = CURRENT_TIMESTAMP
            """,
            (
                source,
                file_path,
                file_offset,
                file_device,
                file_inode,
            ),
        )
