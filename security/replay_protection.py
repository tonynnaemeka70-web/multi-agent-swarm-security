
import sqlite3

from pathlib import Path
from datetime import datetime, timezone


SECURITY_DIR = Path(__file__).resolve().parent
DATABASE_FILE = SECURITY_DIR / "jwt_replay.sqlite3"


def initialize_database():
    """
    Create the replay-protection database and table.
    """

    with sqlite3.connect(DATABASE_FILE) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS used_tokens (
                jti TEXT PRIMARY KEY,
                expires_at INTEGER NOT NULL,
                used_at INTEGER NOT NULL
            )
        """)

        connection.commit()


def consume_token(jti, expires_at):
    """
    Accept a JWT ID only once.

    Returns True if the token is new.
    Returns False if the token has already been used.
    """

    if not isinstance(jti, str) or not jti:
        return False

    if not isinstance(expires_at, (int, float)):
        return False

    current_time = int(
        datetime.now(timezone.utc).timestamp()
    )

    if expires_at <= current_time:
        return False

    try:
        with sqlite3.connect(
            DATABASE_FILE,
            timeout=5
        ) as connection:

            # Remove expired token records.
            connection.execute(
                "DELETE FROM used_tokens WHERE expires_at <= ?",
                (current_time,)
            )

            # Store this token ID.
            connection.execute(
                """
                INSERT INTO used_tokens
                (jti, expires_at, used_at)
                VALUES (?, ?, ?)
                """,
                (jti, int(expires_at), current_time)
            )

            connection.commit()

        return True

    except sqlite3.IntegrityError:
        # The primary key prevents reuse of an existing jti.
        return False


initialize_database()
