"""Penyimpanan SQLite. Satu koneksi, dilindungi lock, karena beban tulisnya kecil."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS scopes (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
  basis TEXT NOT NULL, subdomains INTEGER NOT NULL DEFAULT 0, expires TEXT, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY, tool TEXT NOT NULL, title TEXT NOT NULL, target TEXT, params TEXT NOT NULL,
  command TEXT NOT NULL, status TEXT NOT NULL, exit_code INTEGER, message TEXT, created TEXT NOT NULL,
  started TEXT, finished TEXT, schedule_id INTEGER, truncated INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE, tool TEXT NOT NULL, severity TEXT NOT NULL,
  title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', fix TEXT NOT NULL DEFAULT '', host TEXT NOT NULL,
  port INTEGER, status TEXT NOT NULL DEFAULT 'open', note TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS job_findings (
  job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  PRIMARY KEY (job_id, finding_id)
);
CREATE TABLE IF NOT EXISTS hosts (
  ip TEXT PRIMARY KEY, mac TEXT, vendor TEXT, hostname TEXT, os TEXT, label TEXT NOT NULL DEFAULT '',
  scanned_at TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS services (
  ip TEXT NOT NULL REFERENCES hosts(ip) ON DELETE CASCADE, proto TEXT NOT NULL, port INTEGER NOT NULL,
  name TEXT, product TEXT, state TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  PRIMARY KEY (ip, proto, port)
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL, ip TEXT, message TEXT NOT NULL,
  job_id INTEGER
);
CREATE TABLE IF NOT EXISTS schedules (
  id INTEGER PRIMARY KEY, tool TEXT NOT NULL, params TEXT NOT NULL, every_minutes INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, next_run TEXT NOT NULL, last_job INTEGER, last_error TEXT,
  created TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS jobs_created ON jobs(created);
CREATE INDEX IF NOT EXISTS events_at ON events(at);
"""

JSON_COLUMNS = ("params", "command")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    def __init__(self, path: Path | str):
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        with self.lock:
            self.conn.close()

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        for col in JSON_COLUMNS:
            if isinstance(item.get(col), str):
                item[col] = json.loads(item[col])
        return item

    def all(self, sql: str, args: Iterable = ()) -> list[dict[str, Any]]:
        with self.lock:
            return [self._row(r) for r in self.conn.execute(sql, tuple(args))]

    def one(self, sql: str, args: Iterable = ()) -> dict[str, Any] | None:
        with self.lock:
            row = self.conn.execute(sql, tuple(args)).fetchone()
            return self._row(row) if row else None

    def run(self, sql: str, args: Iterable = ()) -> sqlite3.Cursor:
        with self.lock, self.conn:
            return self.conn.execute(sql, tuple(args))

    # Nama tabel dan kolom di bawah ini selalu berasal dari kode, bukan dari pengguna.
    def insert(self, table: str, **values: Any) -> int:
        cols = ", ".join(values)
        marks = ", ".join("?" * len(values))
        return self.run(
            f"INSERT INTO {table} ({cols}) VALUES ({marks})", [_encode(v) for v in values.values()]
        ).lastrowid

    def update(self, table: str, key: Any, column: str = "id", **values: Any) -> int:
        sets = ", ".join(f"{c}=?" for c in values)
        args = [_encode(v) for v in values.values()] + [key]
        return self.run(f"UPDATE {table} SET {sets} WHERE {column}=?", args).rowcount


def _encode(value: Any) -> Any:
    return json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else value
