"""SQLite persistence layer for NetGuard AI.

Stores parsed syslog events in a local SQLite database so monitoring history
persists across Streamlit reloads and restarts. Uses Python's built-in sqlite3
module with parameterized queries to prevent SQL injection.
"""

import sqlite3
from pathlib import Path
from typing import Dict, List

DEFAULT_DB_PATH = "netguard_logs.db"


def init_db(db_path: str = DEFAULT_DB_PATH) -> None:
    """Create the ``events`` table if it does not already exist.

    Args:
        db_path: Filesystem path to the SQLite database file.
    """
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                host TEXT,
                severity TEXT,
                msg TEXT,
                explanation TEXT,
                recommended_action TEXT
            )
            """
        )
        conn.commit()


def save_events(
    events: List[Dict[str, object]],
    db_path: str = DEFAULT_DB_PATH,
) -> int:
    """Insert a batch of parsed and enriched events into SQLite.

    Args:
        events: List of event dictionaries containing parsed syslog fields.
        db_path: Filesystem path to the SQLite database file.

    Returns:
        The number of rows inserted.
    """
    if not events:
        return 0

    init_db(db_path)
    rows = [
        (
            str(e.get("timestamp", "")),
            str(e.get("host", "")),
            str(e.get("severity", "")),
            str(e.get("msg", "")),
            str(e.get("explanation", "")),
            str(e.get("recommended_action", "")),
        )
        for e in events
    ]
    with sqlite3.connect(db_path) as conn:
        conn.executemany(
            """
            INSERT INTO events (
                timestamp, host, severity, msg, explanation, recommended_action
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    return len(rows)


def load_events(
    limit: int = 500,
    db_path: str = DEFAULT_DB_PATH,
) -> List[Dict[str, object]]:
    """Load the most recent events from SQLite.

    Args:
        limit: Maximum number of events to return (newest first).
        db_path: Filesystem path to the SQLite database file.

    Returns:
        A list of event dictionaries ordered from newest to oldest.
    """
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(
            """
            SELECT timestamp, host, severity, msg, explanation, recommended_action
            FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]


def clear_events(db_path: str = DEFAULT_DB_PATH) -> None:
    """Delete all stored events from the SQLite database.

    Args:
        db_path: Filesystem path to the SQLite database file.
    """
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute("DELETE FROM events")
        conn.commit()
