"""Findings DB, research state, evidence, report rendering."""

from __future__ import annotations

from pathlib import Path

import pytest

from bbh.errors import StateError
from bbh.evidence import EvidenceStore, redact_headers, redact_text
from bbh.findings import FindingsRepo
from bbh.httpclient import HttpResult
from bbh.inventory import UrlInventory
from bbh.program import ProgramConfig
from bbh.report import render_report
from bbh.research import Research
from bbh.state import StateDB

from .conftest import ROOT

ASSET = "https://app.example.test/api/users/5"


@pytest.fixture
def repo(db: StateDB, program: ProgramConfig) -> FindingsRepo:
    return FindingsRepo(db, program.key)


def ready_finding(repo: FindingsRepo, tmp_path: Path, asset: str = ASSET) -> int:
    f, _ = repo.create(
        "IDOR on user endpoint",
        "IDOR",
        asset,
        parameter="id",
        severity="high",
        summary="User A can read user B",
        impact="PII exposure",
    )
    repo.set_repro_steps(f.id, ["Log in as A", "GET /api/users/<B id>"])
    sample = tmp_path / "shot.png"
    sample.write_bytes(b"png")
    EvidenceStore(tmp_path / "ev", repo).add_file(f.id, sample, "response showing B's data")
    return f.id


def test_create_get_list_and_validation(repo: FindingsRepo) -> None:
    f, dups = repo.create("T", "XSS", ASSET)
    assert dups == [] and f.status == "new" and f.severity == "unrated"
    assert [x.id for x in repo.list_findings()] == [f.id]
    assert repo.list_findings(status="validated") == []
    with pytest.raises(StateError):
        repo.create("", "XSS", ASSET)
    with pytest.raises(StateError):
        repo.create("T", "XSS", ASSET, severity="catastrophic")
    with pytest.raises(StateError):
        repo.get(999)
    with pytest.raises(StateError):
        repo.list_findings(status="bogus")


def test_programs_are_isolated(db: StateDB, repo: FindingsRepo) -> None:
    f, _ = repo.create("T", "XSS", ASSET)
    other = FindingsRepo(db, "intigriti/other")
    assert other.list_findings() == []
    with pytest.raises(StateError):
        other.get(f.id)


def test_duplicate_detection_and_marking(repo: FindingsRepo) -> None:
    a, _ = repo.create("A", "IDOR", "https://app.example.test/api/users/5", parameter="id")
    b, dups = repo.create("B", "idor", "https://app.example.test/api/users/9", parameter="ID")
    assert [d.id for d in dups] == [a.id]
    assert [d.id for d in repo.find_duplicates(b.id)] == [a.id]
    dup = repo.mark_duplicate(b.id, a.id)
    assert dup.status == "duplicate" and dup.duplicate_of == a.id
    c, _ = repo.create("C", "XSS", ASSET)
    with pytest.raises(StateError):
        repo.mark_duplicate(c.id, c.id)
    with pytest.raises(StateError):
        repo.mark_duplicate(c.id, b.id)  # b is itself a duplicate
    with pytest.raises(StateError):
        repo.mark_duplicate(c.id, 12345)


def test_update_recomputes_dup_key_and_records_history(repo: FindingsRepo) -> None:
    a, _ = repo.create("A", "IDOR", ASSET, parameter="id")
    b, _ = repo.create("B", "XSS", ASSET, parameter="id")
    assert repo.find_duplicates(b.id) == []
    repo.update(b.id, vuln_class="IDOR")
    assert [d.id for d in repo.find_duplicates(b.id)] == [a.id]
    assert ("vuln_class", "XSS", "IDOR") in [
        (h["field"], h["old_value"], h["new_value"]) for h in repo.history(b.id)
    ]
    with pytest.raises(StateError):
        repo.update(b.id, status="validated")


def test_status_gate_requires_readiness(
    repo: FindingsRepo, program: ProgramConfig, tmp_path: Path
) -> None:
    f, _ = repo.create("T", "IDOR", ASSET)
    with pytest.raises(StateError, match="no reproduction steps"):
        repo.set_status(f.id, "validated")
    assert repo.set_status(f.id, "investigating").status == "investigating"
    fid = ready_finding(repo, tmp_path, asset="https://app.example.test/api/orders/1")
    assert repo.readiness(fid, program.scope) == []
    assert repo.set_status(fid, "validated", program.scope).status == "validated"
    assert repo.set_status(fid, "reported", program.scope).status == "reported"
    with pytest.raises(StateError):
        repo.set_status(fid, "nonsense")


def test_readiness_blocks_out_of_scope_asset(
    repo: FindingsRepo, tmp_path: Path, program: ProgramConfig
) -> None:
    fid = ready_finding(repo, tmp_path, asset="https://evil.test/x")
    assert any("not in scope" in p for p in repo.readiness(fid, program.scope))
    with pytest.raises(StateError):
        repo.set_status(fid, "reported", program.scope)


def test_evidence_hashing_redaction_and_verify(repo: FindingsRepo, tmp_path: Path) -> None:
    f, _ = repo.create("T", "IDOR", ASSET)
    store = EvidenceStore(tmp_path / "ev", repo)
    res = HttpResult(
        ASSET,
        ASSET,
        "GET",
        200,
        [("Set-Cookie", "sid=SECRET"), ("Content-Type", "application/json")],
        b'{"token": "eyJhbGciOi.eyJzdWIiOi.sig123", "k": "AKIAABCDEFGHIJKLMNOP"}',
    )
    ev = store.save_exchange(
        f.id, res, label="Read B's data!", request_headers={"Authorization": "Bearer abc12345678"}
    )
    text = (tmp_path / "ev" / ev.rel_path).read_text(encoding="utf-8")
    assert "SECRET" not in text and "abc12345678" not in text
    assert "[REDACTED_JWT]" in text and "[REDACTED_AWS_KEY_ID]" in text
    assert "read-b-s-data" in ev.rel_path and ev.rel_path.startswith("hackerone__testprog/F")
    assert store.verify(f.id) == []
    (tmp_path / "ev" / ev.rel_path).write_text("tampered", encoding="utf-8")
    assert store.verify(f.id) == [f"hash mismatch: {ev.rel_path}"]
    (tmp_path / "ev" / ev.rel_path).unlink()
    assert store.verify(f.id) == [f"missing: {ev.rel_path}"]


def test_evidence_errors(repo: FindingsRepo, tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "ev", repo)
    f, _ = repo.create("T", "IDOR", ASSET)
    with pytest.raises(StateError):
        store.add_file(f.id, tmp_path / "missing.png")
    with pytest.raises(StateError):
        store.add_file(999, tmp_path / "missing.png")


def test_redaction_helpers() -> None:
    assert redact_headers([("Cookie", "a=b"), ("Accept", "x")]) == [
        ("Cookie", "[REDACTED]"),
        ("Accept", "x"),
    ]
    assert redact_text("Authorization: Bearer abcdefghijkl") == "Authorization: Bearer [REDACTED]"


def test_report_render_and_draft(
    repo: FindingsRepo, program: ProgramConfig, tmp_path: Path
) -> None:
    tpl = ROOT / "templates" / "report.md"
    f, _ = repo.create("Half done", "IDOR", ASSET)
    with pytest.raises(StateError, match="not report-ready"):
        render_report(repo, f.id, program, tpl)
    draft = render_report(repo, f.id, program, tpl, draft=True)
    assert draft.startswith("> DRAFT")
    fid = ready_finding(repo, tmp_path, asset="https://app.example.test/api/orders/1")
    out = render_report(repo, fid, program, tpl)
    assert "IDOR on user endpoint" in out and "1. Log in as A" in out
    assert "{{" not in out and not out.startswith("> DRAFT")


def test_report_rejects_unknown_placeholder(
    repo: FindingsRepo, program: ProgramConfig, tmp_path: Path
) -> None:
    f, _ = repo.create("T", "IDOR", ASSET)
    bad = tmp_path / "t.md"
    bad.write_text("{{nope}}", encoding="utf-8")
    with pytest.raises(StateError, match="unknown placeholders"):
        render_report(repo, f.id, program, bad, draft=True)


def test_leads_and_coverage_gaps(db: StateDB, program: ProgramConfig) -> None:
    r = Research(db, program.key)
    lead = r.add_lead("Check IDOR on orders", area="authorization", priority=1)
    r.add_lead("Low prio", priority=5)
    assert next(x.title for x in r.list_leads()) == "Check IDOR on orders"
    assert r.set_lead_status(lead.id, "testing").status == "testing"
    assert [x.id for x in r.list_leads("testing")] == [lead.id]
    with pytest.raises(StateError):
        r.add_lead("x", priority=9)
    with pytest.raises(StateError):
        r.add_lead("x", area="nope")
    with pytest.raises(StateError):
        r.set_lead_status(lead.id, "bogus")
    with pytest.raises(StateError):
        r.get_lead(404)

    inv = UrlInventory(db, program.scope, program.key)
    inv.add_many(["https://app.example.test/a", "https://app.example.test/b"])
    assert len(r.coverage_gaps("authorization")) == 2
    r.set_coverage("https://app.example.test/a", "authorization", "tested_clean")
    r.set_coverage("https://app.example.test/a", "authorization", "tested_clean", "again")  # upsert
    assert r.coverage_gaps("authorization") == ["https://app.example.test/b"]
    with pytest.raises(StateError):
        r.set_coverage("x", "authorization", "bogus")


def test_state_persists_and_schema_version(tmp_path: Path) -> None:
    path = tmp_path / "s" / "r.sqlite"
    db1 = StateDB(path)
    FindingsRepo(db1, "p/x").create("T", "XSS", ASSET)
    db1.close()
    db2 = StateDB(path)
    assert len(FindingsRepo(db2, "p/x").list_findings()) == 1
    db2.log_request("p/x", {"method": "GET", "url": ASSET, "status": 200})
    assert db2.query("SELECT COUNT(*) AS n FROM request_log")[0]["n"] == 1
    db2.close()
    db3 = StateDB(path)
    db3._conn.execute("PRAGMA user_version = 99")
    db3.close()
    with pytest.raises(RuntimeError):
        StateDB(path)
