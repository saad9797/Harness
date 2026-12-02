"""``bbh`` command line interface. Every network-touching command requires a valid program."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from .analysis import analyze_response, extract_links
from .errors import BbhError
from .evidence import EvidenceStore
from .findings import SEVERITIES, STATUSES, FindingsRepo
from .httpclient import ScopedClient
from .inventory import UrlInventory
from .models import ensure_available, load_models, sync_agents
from .program import ProgramConfig, load_program
from .report import render_report
from .research import AREAS, Research
from .state import StateDB

ROOT = Path.cwd()


def _program(args: argparse.Namespace) -> ProgramConfig:
    path = args.program or os.environ.get("BBH_PROGRAM")
    if not path:
        raise BbhError("no program given: pass --program <program.yaml> or set BBH_PROGRAM")
    return load_program(path)


def _db(args: argparse.Namespace) -> StateDB:
    return StateDB(args.db or os.environ.get("BBH_DB") or ROOT / "state" / "research.sqlite")


def _print(obj: object) -> None:
    print(json.dumps(obj, indent=2, default=lambda o: getattr(o, "__dict__", str(o))))


def cmd_scope_validate(args: argparse.Namespace) -> int:
    p = _program(args)
    print(
        f"OK: {p.key} loaded; {len(p.scope.in_scope)} in-scope and "
        f"{len(p.scope.out_of_scope)} out-of-scope rules"
    )
    return 0


def cmd_scope_check(args: argparse.Namespace) -> int:
    p = _program(args)
    bad = 0
    for url in args.urls:
        d = p.scope.check(url)
        bad += 0 if d.allowed else 1
        print(
            f"{'IN ' if d.allowed else 'OUT'} {url}  [{d.reason}{' | ' + d.rule if d.rule else ''}]"
        )
    return 1 if bad else 0


def cmd_fetch(args: argparse.Namespace) -> int:
    p, db = _program(args), _db(args)
    client = ScopedClient(p, on_event=lambda e: db.log_request(p.key, e))
    inv = UrlInventory(db, p.scope, p.key)
    for url in args.urls:
        res = client.request(url, method=args.method, follow_redirects=not args.no_redirects)
        inv.add(url, source="fetch")
        inv.record_response(res)
        a = analyze_response(res)
        _print(
            {
                "url": res.final_url,
                "status": res.status,
                "error": res.error,
                "blocked_redirect": res.blocked_redirect,
                "content_type": a.content_type,
                "title": a.title,
                "fingerprint": a.fingerprint,
                "observations": [f"{o.kind}: {o.detail}" for o in a.observations],
            }
        )
        if args.links:
            inv.add_many(extract_links(res.text, res.final_url), source=f"links:{url}")
    return 0


def cmd_inventory(args: argparse.Namespace) -> int:
    p, db = _program(args), _db(args)
    inv = UrlInventory(db, p.scope, p.key)
    if args.action == "add":
        lines = Path(args.file).read_text(encoding="utf-8").splitlines() if args.file else args.urls
        _print(inv.add_many([ln.strip() for ln in lines if ln.strip()], source=args.source))
    elif args.action == "list":
        for e in (
            inv.unique_by_signature(not args.all) if args.unique else inv.entries(not args.all)
        ):
            print(f"{'IN ' if e.in_scope else 'OUT'} {e.status_code or '-':>4} {e.url}")
    elif args.action == "export":
        out = (
            inv.export_csv(not args.all) if args.format == "csv" else inv.export_json(not args.all)
        )
        print(out)
    return 0


def cmd_findings(args: argparse.Namespace) -> int:
    p, db = _program(args), _db(args)
    repo = FindingsRepo(db, p.key)
    ev = EvidenceStore(ROOT / "evidence", repo)
    a = args.action
    if a == "add":
        f, dups = repo.create(
            args.title,
            args.vuln_class,
            args.asset,
            parameter=args.parameter,
            severity=args.severity,
            summary=args.summary,
            impact=args.impact,
        )
        print(f"created finding {f.id}")
        if dups:
            print(f"WARNING possible duplicate of: {[d.id for d in dups]}")
    elif a == "list":
        for f in repo.list_findings(args.status, args.severity):
            print(f"#{f.id:<4} {f.status:<14} {f.severity:<13} {f.title}  [{f.asset}]")
    elif a == "show":
        f = repo.get(args.id)
        _print(f)
    elif a == "status":
        repo.set_status(args.id, args.value, p.scope)
        print("ok")
    elif a == "severity":
        repo.set_severity(args.id, args.value)
        print("ok")
    elif a == "step":
        f = repo.get(args.id)
        repo.set_repro_steps(args.id, [*f.repro_steps, args.text])
        print("ok")
    elif a == "evidence":
        print(ev.add_file(args.id, args.file, args.description or "").rel_path)
    elif a == "duplicate":
        repo.mark_duplicate(args.id, args.of)
        print("ok")
    elif a == "readiness":
        problems = repo.readiness(args.id, p.scope) + [f"evidence: {x}" for x in ev.verify(args.id)]
        print("READY" if not problems else "NOT READY:\n- " + "\n- ".join(problems))
        return 1 if problems else 0
    return 0


def cmd_lead(args: argparse.Namespace) -> int:
    p, db = _program(args), _db(args)
    r = Research(db, p.key)
    if args.action == "add":
        lead = r.add_lead(
            args.title,
            hypothesis=args.hypothesis,
            asset=args.asset,
            area=args.area,
            priority=args.priority,
        )
        print(f"lead {lead.id} created")
    elif args.action == "list":
        for lead in r.list_leads(args.status):
            print(f"#{lead.id:<4} P{lead.priority} {lead.status:<9} {lead.area:<15} {lead.title}")
    elif args.action == "status":
        r.set_lead_status(args.id, args.value, args.finding)
        print("ok")
    elif args.action == "gaps":
        print("\n".join(r.coverage_gaps(args.area)))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    p, db = _program(args), _db(args)
    repo = FindingsRepo(db, p.key)
    text = render_report(repo, args.id, p, ROOT / "templates" / "report.md", draft=args.draft)
    out = ROOT / "reports" / p.platform / p.handle / f"F{args.id}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(out)
    return 0


def cmd_models(args: argparse.Namespace) -> int:
    cfg = load_models(args.config)
    avail = args.available.split(",") if args.available else None
    env = os.environ.get("BBH_AVAILABLE_MODELS")
    if avail is None and env:
        avail = env.split(",")
    if args.action == "resolve":
        a = ensure_available(cfg.resolve(args.task), avail)
        print(
            f"{a.task}: tier={a.tier} alias={a.alias} model={a.model_id}"
            + ("" if avail else "  (availability not verified)")
        )
    elif args.action == "pipeline":
        for s in cfg.resolve_pipeline():
            ensure_available(s.assignment, avail)
            print(
                f"{s.stage:<8} -> {s.assignment.model_id} ({s.assignment.tier}) {s.output}"
                + (f" [when: {s.when}]" if s.when else "")
            )
    elif args.action == "sync-agents":
        changed = sync_agents(cfg, args.agents_dir, check_only=args.check)
        for c in changed:
            print(("DIFFERS " if args.check else "updated ") + c)
        return 1 if (changed and args.check) else 0
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="bbh", description="Bug bounty research harness")
    ap.add_argument("--program", help="path to program.yaml (or env BBH_PROGRAM)")
    ap.add_argument("--db", help="state database path (or env BBH_DB)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scope").add_subparsers(dest="action", required=True)
    sc.add_parser("validate").set_defaults(fn=cmd_scope_validate)
    chk = sc.add_parser("check")
    chk.add_argument("urls", nargs="+")
    chk.set_defaults(fn=cmd_scope_check)

    fe = sub.add_parser("fetch", help="scoped, rate-limited fetch + passive analysis")
    fe.add_argument("urls", nargs="+")
    fe.add_argument("--method", default="GET")
    fe.add_argument("--no-redirects", action="store_true")
    fe.add_argument("--links", action="store_true", help="add discovered links to the inventory")
    fe.set_defaults(fn=cmd_fetch)

    inv = sub.add_parser("inventory")
    inv.add_argument("action", choices=["add", "list", "export"])
    inv.add_argument("urls", nargs="*")
    inv.add_argument("--file")
    inv.add_argument("--source", default="manual")
    inv.add_argument("--all", action="store_true", help="include out-of-scope entries")
    inv.add_argument("--unique", action="store_true", help="one entry per URL signature")
    inv.add_argument("--format", choices=["json", "csv"], default="json")
    inv.set_defaults(fn=cmd_inventory)

    fi = sub.add_parser("findings").add_subparsers(dest="action", required=True)
    add = fi.add_parser("add")
    add.add_argument("--title", required=True)
    add.add_argument("--vuln-class", required=True)
    add.add_argument("--asset", required=True)
    add.add_argument("--parameter", default="")
    add.add_argument("--severity", choices=SEVERITIES, default="unrated")
    add.add_argument("--summary", default="")
    add.add_argument("--impact", default="")
    ls = fi.add_parser("list")
    ls.add_argument("--status", choices=STATUSES)
    ls.add_argument("--severity", choices=SEVERITIES)
    for name in ("show", "readiness"):
        fi.add_parser(name).add_argument("id", type=int)
    st = fi.add_parser("status")
    st.add_argument("id", type=int)
    st.add_argument("value", choices=STATUSES)
    sv = fi.add_parser("severity")
    sv.add_argument("id", type=int)
    sv.add_argument("value", choices=SEVERITIES)
    step = fi.add_parser("step")
    step.add_argument("id", type=int)
    step.add_argument("text")
    evp = fi.add_parser("evidence")
    evp.add_argument("id", type=int)
    evp.add_argument("file")
    evp.add_argument("--description")
    dp = fi.add_parser("duplicate")
    dp.add_argument("id", type=int)
    dp.add_argument("--of", type=int, required=True)
    for parser in fi.choices.values():
        parser.set_defaults(fn=cmd_findings)

    ld = sub.add_parser("lead").add_subparsers(dest="action", required=True)
    la = ld.add_parser("add")
    la.add_argument("--title", required=True)
    la.add_argument("--hypothesis", default="")
    la.add_argument("--asset", default="")
    la.add_argument("--area", choices=AREAS, default="other")
    la.add_argument("--priority", type=int, default=3)
    ll = ld.add_parser("list")
    ll.add_argument("--status")
    lst = ld.add_parser("status")
    lst.add_argument("id", type=int)
    lst.add_argument("value")
    lst.add_argument("--finding", type=int)
    lg = ld.add_parser("gaps")
    lg.add_argument("area", choices=AREAS)
    for parser in ld.choices.values():
        parser.set_defaults(fn=cmd_lead)

    rp = sub.add_parser("report")
    rp.add_argument("id", type=int)
    rp.add_argument("--draft", action="store_true", help="render even if not report-ready")
    rp.set_defaults(fn=cmd_report)

    md = sub.add_parser("models").add_subparsers(dest="action", required=True)
    for name in ("resolve", "pipeline", "sync-agents"):
        m = md.add_parser(name)
        m.add_argument("--config", default="config/models.yaml")
        m.add_argument("--available", help="comma list of usable model ids/aliases")
        m.set_defaults(fn=cmd_models)
        if name == "resolve":
            m.add_argument("task")
        if name == "sync-agents":
            m.add_argument("--agents-dir", default=".claude/agents")
            m.add_argument("--check", action="store_true")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.fn(args))
    except BbhError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
