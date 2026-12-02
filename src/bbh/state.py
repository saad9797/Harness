"""Persistent research state (SQLite). One database holds all programs, keyed by program key."""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE assets (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    url_key TEXT NOT NULL,
    host TEXT NOT NULL,
    path TEXT NOT NULL,
    signature TEXT NOT NULL,
    in_scope INTEGER NOT NULL,
    scope_reason TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    status_code INTEGER,
    content_type TEXT,
    fingerprint TEXT,
    UNIQUE (program, url_key)
);
CREATE INDEX idx_assets_sig ON assets (program, signature);

CREATE TABLE findings (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    title TEXT NOT NULL,
    vuln_class TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'unrated',
    status TEXT NOT NULL DEFAULT 'new',
    asset TEXT NOT NULL,
    parameter TEXT NOT NULL DEFAULT '',
    cvss_vector TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    impact TEXT NOT NULL DEFAULT '',
    prerequisites TEXT NOT NULL DEFAULT '',
    repro_steps TEXT NOT NULL DEFAULT '[]',
    remediation TEXT NOT NULL DEFAULT '',
    dup_key TEXT NOT NULL,
    duplicate_of INTEGER REFERENCES findings (id),
    platform_report_id TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX idx_findings_dup ON findings (program, dup_key);

CREATE TABLE finding_history (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings (id),
    field TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT,
    at REAL NOT NULL
);

CREATE TABLE evidence (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings (id),
    rel_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);

CREATE TABLE leads (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    title TEXT NOT NULL,
    hypothesis TEXT NOT NULL DEFAULT '',
    asset TEXT NOT NULL DEFAULT '',
    area TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    priority INTEGER NOT NULL DEFAULT 3,
    rationale TEXT NOT NULL DEFAULT '',
    finding_id INTEGER REFERENCES findings (id),
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE coverage (
    program TEXT NOT NULL,
    asset_key TEXT NOT NULL,
    area TEXT NOT NULL,
    status TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL,
    PRIMARY KEY (program, asset_key, area)
);

CREATE TABLE request_log (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    ts REAL NOT NULL,
    method TEXT,
    url TEXT,
    status INTEGER,
    error TEXT,
    blocked TEXT
);
"""


class StateDB:
    """Thin, thread-safe wrapper around a SQLite connection with schema versioning."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._conn.execute("PRAGMA foreign_keys = ON")
        if self.path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._migrate()

    def _migrate(self) -> None:
        with self._lock:
            version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
            if version == 0:
                self._conn.executescript(SCHEMA)
                self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                self._conn.commit()
            elif version != SCHEMA_VERSION:
                raise RuntimeError(f"unsupported state schema version {version}")

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise

    def query(self, sql: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, params).fetchall())

    def log_request(self, program: str, event: Mapping[str, object]) -> None:
        with self.tx() as c:
            c.execute(
                "INSERT INTO request_log (program, ts, method, url, status, error, blocked)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    program,
                    event.get("ts") or time.time(),
                    event.get("method"),
                    event.get("url"),
                    event.get("status"),
                    event.get("error"),
                    event.get("blocked"),
                ),
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()
