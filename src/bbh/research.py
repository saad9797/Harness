"""Leads (hypotheses to test) and coverage (what was tested where) - the 'what next' state."""

from __future__ import annotations

import time
from dataclasses import dataclass

from .errors import StateError
from .state import StateDB

LEAD_STATUSES = ("open", "testing", "confirmed", "dismissed")
COVERAGE_STATUSES = (
    "untested",
    "in_progress",
    "tested_clean",
    "tested_issue",
    "blocked",
    "skipped",
)
AREAS = (
    "recon",
    "authentication",
    "authorization",
    "api",
    "business_logic",
    "client_side",
    "other",
)


@dataclass
class Lead:
    id: int
    title: str
    hypothesis: str
    asset: str
    area: str
    status: str
    priority: int
    rationale: str
    finding_id: int | None


class Research:
    def __init__(self, db: StateDB, program: str) -> None:
        self.db, self.program = db, program

    def add_lead(
        self,
        title: str,
        *,
        hypothesis: str = "",
        asset: str = "",
        area: str = "other",
        priority: int = 3,
        rationale: str = "",
    ) -> Lead:
        if not title.strip():
            raise StateError("lead title required")
        if area not in AREAS:
            raise StateError(f"area must be one of {AREAS}")
        if not 1 <= priority <= 5:
            raise StateError("priority must be 1 (highest) .. 5")
        now = time.time()
        with self.db.tx() as c:
            cur = c.execute(
                "INSERT INTO leads (program, title, hypothesis, asset, area, priority, rationale,"
                " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    self.program,
                    title.strip(),
                    hypothesis,
                    asset,
                    area,
                    priority,
                    rationale,
                    now,
                    now,
                ),
            )
            lead_id = int(cur.lastrowid or 0)
        return self.get_lead(lead_id)

    def get_lead(self, lead_id: int) -> Lead:
        rows = self.db.query(
            "SELECT * FROM leads WHERE id = ? AND program = ?", (lead_id, self.program)
        )
        if not rows:
            raise StateError(f"lead {lead_id} not found")
        return self._lead(rows[0])

    @staticmethod
    def _lead(r: object) -> Lead:
        row = dict(r)  # type: ignore[call-overload]
        return Lead(
            row["id"],
            row["title"],
            row["hypothesis"],
            row["asset"],
            row["area"],
            row["status"],
            row["priority"],
            row["rationale"],
            row["finding_id"],
        )

    def list_leads(self, status: str | None = None) -> list[Lead]:
        sql, params = "SELECT * FROM leads WHERE program = ?", [self.program]
        if status:
            if status not in LEAD_STATUSES:
                raise StateError(f"status must be one of {LEAD_STATUSES}")
            sql, params = sql + " AND status = ?", [*params, status]
        rows = self.db.query(sql + " ORDER BY priority, id", tuple(params))
        return [self._lead(r) for r in rows]

    def set_lead_status(self, lead_id: int, status: str, finding_id: int | None = None) -> Lead:
        if status not in LEAD_STATUSES:
            raise StateError(f"status must be one of {LEAD_STATUSES}")
        self.get_lead(lead_id)
        with self.db.tx() as c:
            c.execute(
                "UPDATE leads SET status = ?, finding_id = COALESCE(?, finding_id),"
                " updated_at = ? WHERE id = ?",
                (status, finding_id, time.time(), lead_id),
            )
        return self.get_lead(lead_id)

    def set_coverage(self, asset_key: str, area: str, status: str, note: str = "") -> None:
        if area not in AREAS:
            raise StateError(f"area must be one of {AREAS}")
        if status not in COVERAGE_STATUSES:
            raise StateError(f"status must be one of {COVERAGE_STATUSES}")
        with self.db.tx() as c:
            c.execute(
                "INSERT INTO coverage (program, asset_key, area, status, note, updated_at)"
                " VALUES (?,?,?,?,?,?) ON CONFLICT (program, asset_key, area) DO UPDATE SET"
                " status = excluded.status, note = excluded.note, updated_at = excluded.updated_at",
                (self.program, asset_key, area, status, note, time.time()),
            )

    def coverage_gaps(self, area: str) -> list[str]:
        """In-scope inventory URLs (unique by signature) with no finished test for ``area``."""
        rows = self.db.query(
            "SELECT MIN(a.url_key) AS url FROM assets a WHERE a.program = ? AND a.in_scope = 1"
            " GROUP BY a.signature ORDER BY url",
            (self.program,),
        )
        done = {
            r["asset_key"]
            for r in self.db.query(
                "SELECT asset_key FROM coverage WHERE program = ? AND area = ?"
                " AND status IN ('tested_clean', 'tested_issue', 'skipped')",
                (self.program, area),
            )
        }
        return [r["url"] for r in rows if r["url"] not in done]
