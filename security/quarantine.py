import sqlite3
from pathlib import Path
from datetime import datetime, timezone

SECURITY_DIR = Path(__file__).resolve().parent
DATABASE_FILE = SECURITY_DIR / "quarantine.sqlite3"


def initialize_database():
    """Create the persistent agent quarantine database."""

    with sqlite3.connect(DATABASE_FILE) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS quarantined_agents (
                agent_id TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                quarantined_at TEXT NOT NULL
            )
        """)
        connection.commit()


def is_quarantined(agent_id):
    """Return True if the agent is currently quarantined."""

    with sqlite3.connect(DATABASE_FILE) as connection:
        result = connection.execute(
            "SELECT 1 FROM quarantined_agents WHERE agent_id = ?",
            (agent_id,)
        ).fetchone()

    return result is not None


def quarantine_agent(agent_id, reason):
    """Add an agent to quarantine or update its reason."""

    quarantined_at = datetime.now(timezone.utc).isoformat()

    with sqlite3.connect(DATABASE_FILE) as connection:
        connection.execute("""
            INSERT INTO quarantined_agents
            (agent_id, reason, quarantined_at)
            VALUES (?, ?, ?)
            ON CONFLICT(agent_id) DO UPDATE SET
                reason = excluded.reason,
                quarantined_at = excluded.quarantined_at
        """, (agent_id, reason, quarantined_at))
        connection.commit()

    return True


def release_agent(agent_id):
    """Remove an agent from quarantine."""

    with sqlite3.connect(DATABASE_FILE) as connection:
        cursor = connection.execute(
            "DELETE FROM quarantined_agents WHERE agent_id = ?",
            (agent_id,)
        )
        connection.commit()

    return cursor.rowcount > 0


initialize_database()
