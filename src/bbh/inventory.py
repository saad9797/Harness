"""URL inventory persisted in the state DB. Out-of-scope URLs are recorded but flagged."""

from __future__ import annotations

import csv
import io
import json
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass

from .dedupe import response_fingerprint, url_signature
from .errors import UrlError
from .httpclient import HttpResult
from .scope import ScopeGuard
from .state import StateDB
from .urlnorm import normalize_url


@dataclass
class IngestStats:
    added: int = 0
    existing: int = 0
    out_of_scope: int = 0
    invalid: int = 0


@dataclass
class InventoryEntry:
    url: str
    host: str
    path: str
    signature: str
    in_scope: bool
    source: str
    status_code: int | None
    content_type: str | None
    fingerprint: str | None


class UrlInventory:
    def __init__(self, db: StateDB, guard: ScopeGuard, program: str) -> None:
        self.db, self.guard, self.program = db, guard, program

    def add(self, url: str, source: str = "") -> str:
        """Add one URL. Returns 'added', 'existing', or 'invalid'."""
        try:
            n = normalize_url(url)
            sig = url_signature(url)
        except UrlError:
            return "invalid"
        decision = self.guard.check(url)
        now = time.time()
        with self.db.tx() as c:
            cur = c.execute(
                "INSERT OR IGNORE INTO assets (program, url_key, host, path, signature, in_scope,"
                " scope_reason, source, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    self.program,
                    n.url,
                    n.host,
                    n.path,
                    sig,
                    int(decision.allowed),
                    decision.reason,
                    source,
                    now,
                    now,
                ),
            )
            if cur.rowcount == 0:
                c.execute(
                    "UPDATE assets SET last_seen = ? WHERE program = ? AND url_key = ?",
                    (now, self.program, n.url),
                )
                return "existing"
        return "added"

    def add_many(self, urls: Iterable[str], source: str = "") -> IngestStats:
        stats = IngestStats()
        for u in urls:
            outcome = self.add(u, source)
            if outcome == "invalid":
                stats.invalid += 1
                continue
            if outcome == "added":
                stats.added += 1
            else:
                stats.existing += 1
            if not self.guard.check(u).allowed:
                stats.out_of_scope += 1
        return stats

    def record_response(self, result: HttpResult) -> None:
        """Attach status/content-type/fingerprint from a fetched response to its URL."""
        ctype = result.header("content-type")
        fp = response_fingerprint(result.status, ctype, result.body)
        n = normalize_url(result.final_url)
        with self.db.tx() as c:
            c.execute(
                "UPDATE assets SET status_code = ?, content_type = ?, fingerprint = ?,"
                " last_seen = ? WHERE program = ? AND url_key = ?",
                (result.status, ctype, fp, time.time(), self.program, n.url),
            )

    def entries(self, in_scope_only: bool = True) -> list[InventoryEntry]:
        sql = "SELECT * FROM assets WHERE program = ?"
        if in_scope_only:
            sql += " AND in_scope = 1"
        rows = self.db.query(sql + " ORDER BY host, path, url_key", (self.program,))
        return [
            InventoryEntry(
                r["url_key"],
                r["host"],
                r["path"],
                r["signature"],
                bool(r["in_scope"]),
                r["source"],
                r["status_code"],
                r["content_type"],
                r["fingerprint"],
            )
            for r in rows
        ]

    def unique_by_signature(self, in_scope_only: bool = True) -> list[InventoryEntry]:
        seen: set[str] = set()
        out: list[InventoryEntry] = []
        for e in self.entries(in_scope_only):
            if e.signature not in seen:
                seen.add(e.signature)
                out.append(e)
        return out

    def export_json(self, in_scope_only: bool = True) -> str:
        return json.dumps([asdict(e) for e in self.entries(in_scope_only)], indent=2)

    def export_csv(self, in_scope_only: bool = True) -> str:
        buf = io.StringIO()
        fields = list(InventoryEntry.__dataclass_fields__)
        writer = csv.DictWriter(buf, fieldnames=fields)
        writer.writeheader()
        for e in self.entries(in_scope_only):
            writer.writerow(asdict(e))
        return buf.getvalue()
