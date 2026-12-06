import sqlite3
import time

from pathlib import Path
from functools import wraps
from flask import request, jsonify, g
from security.audit_logger import write_audit_event


SECURITY_DIR = Path(__file__).resolve().parent
DATABASE_FILE = SECURITY_DIR / "rate_limits.sqlite3"

MAX_REQUESTS = 10
WINDOW_SECONDS = 60


def initialize_database():
    """Create the persistent rate-limit database."""

    with sqlite3.connect(DATABASE_FILE) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS rate_limit_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id TEXT NOT NULL,
                request_time REAL NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_rate_limit_client_time
            ON rate_limit_requests(client_id, request_time)
        """)

        connection.commit()


def persistent_limit(func):
    """
    Allow a maximum of 10 requests per client
    within a rolling 60-second window.
    """

    @wraps(func)
    def wrapper(*args, **kwargs):

        client_id = request.remote_addr or "unknown"
        current_time = time.time()
        window_start = current_time - WINDOW_SECONDS

        with sqlite3.connect(
            DATABASE_FILE,
            timeout=10
        ) as connection:

            connection.execute("BEGIN IMMEDIATE")

            connection.execute(
                """
                DELETE FROM rate_limit_requests
                WHERE request_time <= ?
                """,
                (window_start,)
            )

            result = connection.execute(
                """
                SELECT COUNT(*)
                FROM rate_limit_requests
                WHERE client_id = ?
                AND request_time > ?
                """,
                (client_id, window_start)
            ).fetchone()

            request_count = result[0]

            if request_count >= MAX_REQUESTS:
                connection.commit()

                write_audit_event(
                    event_type="rate_limit_exceeded",
                    correlation_id=getattr(g, "correlation_id", None),
                    agent_id="gateway",
                    action=request.path,
                    decision="blocked",
                    reason=(
                        f"Client {client_id} exceeded "
                        f"{MAX_REQUESTS} requests in "
                        f"{WINDOW_SECONDS} seconds"
                    ),
                    mtls_subject=getattr(g, "mtls_subject", None)
                )

                return jsonify({
                    "error": "Rate limit exceeded",
                    "limit": MAX_REQUESTS,
                    "window_seconds": WINDOW_SECONDS
                }), 429

            connection.execute(
                """
                INSERT INTO rate_limit_requests
                (client_id, request_time)
                VALUES (?, ?)
                """,
                (client_id, current_time)
            )

            connection.commit()

        return func(*args, **kwargs)

    return wrapper


initialize_database()
