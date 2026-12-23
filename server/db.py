"""sqlite3 (stdlib) device registry for MeshDrop M1.

Two tables:
  devices  — paired phones: id (uuid), name, paired_at, last_seen
  pairings — one-time pairing tokens/codes with TTL and revocation

Thread-safety: one connection per call via a lock (simple, low traffic).
"""

import sqlite3
import threading
import time
from pathlib import Path
from typing import Optional

DB_PATH = Path(__file__).resolve().parent.parent / "meshdrop.db"

_lock = threading.Lock()


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db() -> None:
    with _lock, _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id        TEXT PRIMARY KEY,
                name      TEXT NOT NULL,
                paired_at REAL NOT NULL,
                last_seen REAL,
                public_key TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pairings (
                token      TEXT PRIMARY KEY,
                code       TEXT NOT NULL UNIQUE,
                expires_at REAL NOT NULL,
                used       INTEGER NOT NULL DEFAULT 0,
                revoked    INTEGER NOT NULL DEFAULT 0,
                device_id  TEXT
            )
            """
        )
        # Migration: add public_key column if it doesn't exist
        try:
            conn.execute("ALTER TABLE devices ADD COLUMN public_key TEXT")
        except sqlite3.OperationalError:
            pass  # Column already exists


# ---------------------------------------------------------------- devices


def upsert_device(device_id: str, name: str, last_seen: Optional[float] = None) -> None:
    now = time.time() if last_seen is None else last_seen
    with _lock, _connect() as conn:
        conn.execute(
            """
            INSERT INTO devices (id, name, paired_at, last_seen)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET name = excluded.name
            """,
            (device_id, name, now, now),
        )


def list_devices() -> list[dict]:
    with _lock, _connect() as conn:
        rows = conn.execute(
            "SELECT id, name, paired_at, last_seen, public_key FROM devices ORDER BY paired_at"
        ).fetchall()
    return [dict(r) for r in rows]


def get_device(device_id: str) -> Optional[dict]:
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT id, name, paired_at, last_seen, public_key FROM devices WHERE id = ?",
            (device_id,),
        ).fetchone()
    return dict(row) if row else None


def set_device_public_key(device_id: str, public_key: str) -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "UPDATE devices SET public_key = ? WHERE id = ?",
            (public_key, device_id),
        )


def delete_device(device_id: str) -> bool:
    with _lock, _connect() as conn:
        cur = conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    return cur.rowcount > 0


# ---------------------------------------------------------------- pairings


def insert_pairing(token: str, code: str, expires_at: float) -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "INSERT INTO pairings (token, code, expires_at) VALUES (?, ?, ?)",
            (token, code, expires_at),
        )


def get_pairing_by_token(token: str) -> Optional[dict]:
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT * FROM pairings WHERE token = ?", (token,)
        ).fetchone()
    return dict(row) if row else None


def get_pairing_by_code(code: str) -> Optional[dict]:
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT * FROM pairings WHERE code = ?", (code,)
        ).fetchone()
    return dict(row) if row else None


def mark_pairing_used(token: str, device_id: str) -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "UPDATE pairings SET used = 1, device_id = ? WHERE token = ?",
            (device_id, token),
        )


def revoke_pairing(token: str) -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "UPDATE pairings SET revoked = 1 WHERE token = ?", (token,)
        )


def revoke_pairings_for_device(device_id: str) -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "UPDATE pairings SET revoked = 1 WHERE device_id = ?", (device_id,)
        )