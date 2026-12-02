"""Findings database: status, severity, evidence, reproduction steps, duplicate tracking."""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass, field

from .dedupe import finding_dup_key
from .errors import StateError
from .scope import ScopeGuard
from .state import StateDB

STATUSES = (
    "new",
    "investigating",
    "validated",
    "reported",
    "triaged",
    "resolved",
    "duplicate",
    "informative",
    "not_applicable",
    "wont_fix",
)
SEVERITIES = ("unrated", "informational", "low", "medium", "high", "critical")
_UPDATABLE = {
    "title",
    "vuln_class",
    "asset",
    "parameter",
    "cvss_vector",
    "summary",
    "impact",
    "prerequisites",
    "remediation",
    "platform_report_id",
}


@dataclass
class Evidence:
    id: int
    finding_id: int
    rel_path: str
    sha256: str
    description: str


@dataclass
class Finding:
    id: int
    program: str
    title: str
    vuln_class: str
    severity: str
    status: str
    asset: str
    parameter: str
    cvss_vector: str
    summary: str
    impact: str
    prerequisites: str
    repro_steps: list[str]
    remediation: str
    dup_key: str
    duplicate_of: int | None
    platform_report_id: str
    created_at: float
    updated_at: float
    evidence: list[Evidence] = field(default_factory=list)


def _row_to_finding(row: sqlite3.Row) -> Finding:
    d = dict(row)
    d["repro_steps"] = json.loads(d["repro_steps"])
    return Finding(**d)


class FindingsRepo:
    def __init__(self, db: StateDB, program: str) -> None:
        self.db = db
        self.program = program

    # -- create / read ------------------------------------------------------------------
    def create(
        self,
        title: str,
        vuln_class: str,
        asset: str,
        *,
        parameter: str = "",
        severity: str = "unrated",
        summary: str = "",
        impact: str = "",
        prerequisites: str = "",
        repro_steps: list[str] | None = None,
        remediation: str = "",
        cvss_vector: str = "",
    ) -> tuple[Finding, list[Finding]]:
        """Create a finding; returns it plus any existing findings with the same dup key."""
        if not title.strip() or not vuln_class.strip() or not asset.strip():
            raise StateError("title, vuln_class and asset are required")
        self._check_severity(severity)
        key = finding_dup_key(asset, vuln_class, parameter)
        existing = self.find_duplicates_by_key(key)
        now = time.time()
        with self.db.tx() as c:
            cur = c.execute(
                "INSERT INTO findings (program, title, vuln_class, severity, asset, parameter,"
                " cvss_vector, summary, impact, prerequisites, repro_steps, remediation, dup_key,"
                " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    self.program,
                    title.strip(),
                    vuln_class.strip(),
                    severity,
                    asset.strip(),
                    parameter,
                    cvss_vector,
                    summary,
                    impact,
                    prerequisites,
                    json.dumps(repro_steps or []),
                    remediation,
                    key,
                    now,
                    now,
                ),
            )
            fid = int(cur.lastrowid or 0)
        return self.get(fid), existing

    def get(self, finding_id: int) -> Finding:
        rows = self.db.query(
            "SELECT * FROM findings WHERE id = ? AND program = ?", (finding_id, self.program)
        )
        if not rows:
            raise StateError(f"finding {finding_id} not found in program {self.program}")
        f = _row_to_finding(rows[0])
        f.evidence = [
            Evidence(r["id"], r["finding_id"], r["rel_path"], r["sha256"], r["description"])
            for r in self.db.query(
                "SELECT * FROM evidence WHERE finding_id = ? ORDER BY id", (finding_id,)
            )
        ]
        return f

    def list_findings(
        self, status: str | None = None, severity: str | None = None
    ) -> list[Finding]:
        sql, params = "SELECT * FROM findings WHERE program = ?", [self.program]
        if status:
            self._check_status(status)
            sql, params = sql + " AND status = ?", [*params, status]
        if severity:
            self._check_severity(severity)
            sql, params = sql + " AND severity = ?", [*params, severity]
        rows = self.db.query(sql + " ORDER BY id", tuple(params))
        return [_row_to_finding(r) for r in rows]

    # -- mutation -----------------------------------------------------------------------
    def _record(self, c: sqlite3.Connection, fid: int, name: str, old: object, new: object) -> None:
        c.execute(
            "INSERT INTO finding_history (finding_id, field, old_value, new_value, at)"
            " VALUES (?,?,?,?,?)",
            (
                fid,
                name,
                None if old is None else str(old),
                None if new is None else str(new),
                time.time(),
            ),
        )

    def update(self, finding_id: int, **fields: str) -> Finding:
        f = self.get(finding_id)
        bad = set(fields) - _UPDATABLE
        if bad:
            raise StateError(f"cannot update fields: {sorted(bad)}")
        merged = {**{k: getattr(f, k) for k in _UPDATABLE}, **fields}
        key = finding_dup_key(merged["asset"], merged["vuln_class"], merged["parameter"])
        with self.db.tx() as c:
            for name, new in fields.items():
                old = getattr(f, name)
                if old != new:
                    c.execute(f"UPDATE findings SET {name} = ? WHERE id = ?", (new, finding_id))
                    self._record(c, finding_id, name, old, new)
            c.execute(
                "UPDATE findings SET dup_key = ?, updated_at = ? WHERE id = ?",
                (key, time.time(), finding_id),
            )
        return self.get(finding_id)

    def set_severity(self, finding_id: int, severity: str) -> Finding:
        self._check_severity(severity)
        f = self.get(finding_id)
        with self.db.tx() as c:
            c.execute(
                "UPDATE findings SET severity = ?, updated_at = ? WHERE id = ?",
                (severity, time.time(), finding_id),
            )
            self._record(c, finding_id, "severity", f.severity, severity)
        return self.get(finding_id)

    def set_repro_steps(self, finding_id: int, steps: list[str]) -> Finding:
        f = self.get(finding_id)
        clean = [s.strip() for s in steps if s.strip()]
        with self.db.tx() as c:
            c.execute(
                "UPDATE findings SET repro_steps = ?, updated_at = ? WHERE id = ?",
                (json.dumps(clean), time.time(), finding_id),
            )
            self._record(c, finding_id, "repro_steps", len(f.repro_steps), len(clean))
        return self.get(finding_id)

    def set_status(self, finding_id: int, status: str, guard: ScopeGuard | None = None) -> Finding:
        """Change status; 'validated' and 'reported' require a clean readiness check."""
        self._check_status(status)
        f = self.get(finding_id)
        if status in ("validated", "reported"):
            problems = self.readiness(finding_id, guard)
            if problems:
                raise StateError(f"cannot mark {status}: " + "; ".join(problems))
        with self.db.tx() as c:
            c.execute(
                "UPDATE findings SET status = ?, updated_at = ? WHERE id = ?",
                (status, time.time(), finding_id),
            )
            self._record(c, finding_id, "status", f.status, status)
        return self.get(finding_id)

    def add_evidence(
        self, finding_id: int, rel_path: str, sha256: str, description: str = ""
    ) -> Evidence:
        self.get(finding_id)
        with self.db.tx() as c:
            cur = c.execute(
                "INSERT INTO evidence (finding_id, rel_path, sha256, description, created_at)"
                " VALUES (?,?,?,?,?)",
                (finding_id, rel_path, sha256, description, time.time()),
            )
            c.execute("UPDATE findings SET updated_at = ? WHERE id = ?", (time.time(), finding_id))
        return Evidence(int(cur.lastrowid or 0), finding_id, rel_path, sha256, description)

    # -- duplicates ---------------------------------------------------------------------
    def find_duplicates_by_key(self, key: str, exclude_id: int | None = None) -> list[Finding]:
        rows = self.db.query(
            "SELECT * FROM findings WHERE program = ? AND dup_key = ? AND id != ? ORDER BY id",
            (self.program, key, exclude_id or -1),
        )
        return [_row_to_finding(r) for r in rows]

    def find_duplicates(self, finding_id: int) -> list[Finding]:
        f = self.get(finding_id)
        return self.find_duplicates_by_key(f.dup_key, exclude_id=finding_id)

    def mark_duplicate(self, finding_id: int, of_id: int) -> Finding:
        """Mark ``finding_id`` as a duplicate of an existing finding in this program."""
        if finding_id == of_id:
            raise StateError("a finding cannot duplicate itself")
        f, original = self.get(finding_id), self.get(of_id)
        if original.duplicate_of is not None:
            raise StateError(f"finding {of_id} is itself a duplicate of {original.duplicate_of}")
        with self.db.tx() as c:
            c.execute(
                "UPDATE findings SET status = 'duplicate', duplicate_of = ?, updated_at = ?"
                " WHERE id = ?",
                (of_id, time.time(), finding_id),
            )
            self._record(c, finding_id, "duplicate_of", None, of_id)
            self._record(c, finding_id, "status", f.status, "duplicate")
        return self.get(finding_id)

    def history(self, finding_id: int) -> list[sqlite3.Row]:
        return self.db.query(
            "SELECT * FROM finding_history WHERE finding_id = ? ORDER BY id", (finding_id,)
        )

    # -- readiness ----------------------------------------------------------------------
    def readiness(self, finding_id: int, guard: ScopeGuard | None = None) -> list[str]:
        """Return the list of problems blocking validation/reporting (empty = ready)."""
        f = self.get(finding_id)
        problems: list[str] = []
        if f.severity == "unrated":
            problems.append("severity not set")
        if not f.summary.strip():
            problems.append("summary missing")
        if not f.impact.strip():
            problems.append("impact missing")
        if not f.repro_steps:
            problems.append("no reproduction steps")
        if not f.evidence:
            problems.append("no evidence attached")
        if f.duplicate_of is not None or f.status == "duplicate":
            problems.append("finding is marked duplicate")
        dups = [d for d in self.find_duplicates(finding_id) if d.status not in ("not_applicable",)]
        if dups:
            problems.append(f"possible duplicate of finding(s) {[d.id for d in dups]}")
        if guard is not None:
            decision = guard.check(f.asset)
            if not decision.allowed:
                problems.append(f"asset not in scope: {decision.reason}")
        return problems

    # -- validation helpers -------------------------------------------------------------
    @staticmethod
    def _check_status(status: str) -> None:
        if status not in STATUSES:
            raise StateError(f"invalid status {status!r}; choose from {STATUSES}")

    @staticmethod
    def _check_severity(severity: str) -> None:
        if severity not in SEVERITIES:
            raise StateError(f"invalid severity {severity!r}; choose from {SEVERITIES}")
