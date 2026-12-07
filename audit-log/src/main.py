import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query
import psycopg
from psycopg.rows import dict_row
from pydantic import BaseModel


DATABASE_URL = os.getenv("DATABASE_URL")
DB_PATH = os.getenv("SQLITE_PATH", str(Path(tempfile.gettempdir()) / "nadacs-audit.db"))

class AuditEvent(BaseModel):
    event_type: str
    payload: dict[str, Any]
    event_key: str | None = None


def using_postgres() -> bool:
    return bool(DATABASE_URL or os.getenv("PGHOST"))


def connect_sqlite():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def connect_postgres():
    return psycopg.connect(DATABASE_URL or "", row_factory=dict_row, connect_timeout=3)


@contextmanager
def connect():
    conn = connect_postgres() if using_postgres() else connect_sqlite()
    try:
        with conn:
            yield conn
    finally:
        if not using_postgres():
            conn.close()


@asynccontextmanager
async def lifespan(_app):
    postgres = using_postgres()
    id_type = "BIGSERIAL PRIMARY KEY" if postgres else "INTEGER PRIMARY KEY AUTOINCREMENT"
    payload_type = "JSONB" if postgres else "TEXT"
    time_type = "TIMESTAMPTZ" if postgres else "TEXT"
    with connect() as conn:
        conn.execute(f"""
            CREATE TABLE IF NOT EXISTS audit_events (
              id {id_type},
              event_type TEXT NOT NULL,
              payload {payload_type} NOT NULL,
              previous_hash TEXT NOT NULL,
              event_hash TEXT NOT NULL,
              created_at {time_type} NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_event_keys (
                event_key TEXT PRIMARY KEY,
                event_id BIGINT NOT NULL REFERENCES audit_events(id)
            )
        """)
    yield


app = FastAPI(title="NADACS Audit Log", version="0.1.0", lifespan=lifespan)


def latest_hash(conn) -> str:
    row = conn.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
    return row["event_hash"] if row else "GENESIS"


def hash_event(event_type: str, payload: dict[str, Any], previous_hash: str, created_at: str) -> str:
    canonical = json.dumps(
        {
            "event_type": event_type,
            "payload": payload,
            "previous_hash": previous_hash,
            "created_at": created_at,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def normalize_created_at(value: Any) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


@app.get("/health")
def health():
    with connect() as conn:
        count = conn.execute("SELECT COUNT(*) AS count FROM audit_events").fetchone()["count"]
    return {"status": "ok", "events": count}


@app.post("/events")
def create_event(event: AuditEvent):
    with connect() as conn:
        if using_postgres():
            conn.execute("LOCK TABLE audit_events IN SHARE ROW EXCLUSIVE MODE")
        else:
            conn.execute("BEGIN IMMEDIATE")
        placeholder = "%s" if using_postgres() else "?"
        if event.event_key:
            existing = conn.execute(
                "SELECT id, event_type, previous_hash, event_hash, created_at FROM audit_events "
                f"JOIN audit_event_keys ON event_id = id WHERE event_key = {placeholder}",
                (event.event_key,),
            ).fetchone()
            if existing:
                return dict(existing)
        created_at = datetime.now(timezone.utc).isoformat()
        previous_hash = latest_hash(conn)
        payload = json.dumps(event.payload, sort_keys=True)
        canonical_payload = event.payload
        if using_postgres():
            # JSONB normalizes numbers, so hash the same representation verification will read.
            canonical_payload = conn.execute("SELECT %s::jsonb AS payload", (payload,)).fetchone()["payload"]
        event_hash = hash_event(event.event_type, canonical_payload, previous_hash, created_at)
        if using_postgres():
            cursor = conn.execute(
                """
                INSERT INTO audit_events (event_type, payload, previous_hash, event_hash, created_at)
                VALUES (%s, %s::jsonb, %s, %s, %s)
                RETURNING id
                """,
                (event.event_type, payload, previous_hash, event_hash, created_at),
            )
            event_id = cursor.fetchone()["id"]
        else:
            cursor = conn.execute(
                """
                INSERT INTO audit_events (event_type, payload, previous_hash, event_hash, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (event.event_type, payload, previous_hash, event_hash, created_at),
            )
            event_id = cursor.lastrowid
        if event.event_key:
            conn.execute(
                f"INSERT INTO audit_event_keys VALUES ({placeholder}, {placeholder})",
                (event.event_key, event_id),
            )
        return {
            "id": event_id,
            "event_type": event.event_type,
            "previous_hash": previous_hash,
            "event_hash": event_hash,
            "created_at": created_at,
        }


@app.get("/events")
def list_events(limit: int = Query(default=100, ge=1, le=500)):
    with connect() as conn:
        if using_postgres():
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY id DESC LIMIT %s",
                (limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
    return [
        {**dict(row), "payload": row["payload"] if using_postgres() else json.loads(row["payload"])}
        for row in rows
    ]


@app.get("/verify")
def verify_chain():
    with connect() as conn:
        rows = conn.execute("SELECT * FROM audit_events ORDER BY id ASC").fetchall()

    previous = "GENESIS"
    for row in rows:
        payload = row["payload"] if isinstance(row["payload"], dict) else json.loads(row["payload"])
        created_at = row["created_at"]
        if isinstance(created_at, datetime):
            created_at = created_at.astimezone(timezone.utc)
        expected = hash_event(row["event_type"], payload, previous, normalize_created_at(created_at))
        if row["previous_hash"] != previous or row["event_hash"] != expected:
            return {"valid": False, "failed_at": row["id"]}
        previous = row["event_hash"]
    return {"valid": True, "events": len(rows)}
