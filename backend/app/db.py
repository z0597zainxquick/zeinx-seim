"""
db.py — thin PostgreSQL connection helper shared by the API and the ingestion
workers. Uses a thread-safe psycopg2 connection pool (fine for a single-box SIEM;
swap for asyncpg + connection pooling if this ever needs to scale out).
"""

import os
from contextlib import contextmanager

import psycopg2
import psycopg2.extras
from psycopg2 import pool
from dotenv import load_dotenv

load_dotenv()

_pool = psycopg2.pool.ThreadedConnectionPool(
    minconn=1,
    maxconn=10,
    host=os.getenv("DB_HOST", "localhost"),
    port=os.getenv("DB_PORT", "5432"),
    dbname=os.getenv("DB_NAME", "zeinx_siem"),
    user=os.getenv("DB_USER", "postgres"),
    password=os.getenv("DB_PASSWORD", ""),
)


@contextmanager
def get_conn():
    conn = _pool.getconn()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        _pool.putconn(conn)


@contextmanager
def get_cursor(dict_rows: bool = True):
    with get_conn() as conn:
        cursor_factory = psycopg2.extras.RealDictCursor if dict_rows else None
        cur = conn.cursor(cursor_factory=cursor_factory)
        try:
            yield cur
        finally:
            cur.close()


def get_or_create_host(hostname: str, os_type: str = "linux") -> str:
    """Return the UUID of a host row, creating it if it doesn't exist yet."""
    with get_cursor() as cur:
        cur.execute("SELECT id FROM hosts WHERE hostname = %s", (hostname,))
        row = cur.fetchone()
        if row:
            cur.execute(
                "UPDATE hosts SET last_seen_at = now() WHERE id = %s", (row["id"],)
            )
            return row["id"]

        cur.execute(
            """
            INSERT INTO hosts (hostname, os_type, status, last_seen_at)
            VALUES (%s, %s, 'active', now())
            RETURNING id
            """,
            (hostname, os_type),
        )
        return cur.fetchone()["id"]


def touch_log_source(source_type: str):
    """Marks a log source as 'alive right now' — called by ingestion workers
    every time they process incoming data. The Log Sources page and the
    silence-detection rule both read last_ingested_at written here."""
    with get_cursor() as cur:
        cur.execute(
            "UPDATE log_sources SET last_ingested_at = now() WHERE source_type = %s",
            (source_type,),
        )
