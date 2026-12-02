"""Render a finding into the bug bounty report template."""

from __future__ import annotations

import re
from pathlib import Path

from .errors import StateError
from .findings import Finding, FindingsRepo
from .program import ProgramConfig

_PLACEHOLDER = re.compile(r"\{\{\s*([a-z_]+)\s*\}\}")


def _values(f: Finding, program: ProgramConfig) -> dict[str, str]:
    steps = "\n".join(f"{i}. {s}" for i, s in enumerate(f.repro_steps, 1)) or "_(none recorded)_"
    ev = "\n".join(
        f"- `{e.rel_path}` (sha256 `{e.sha256[:12]}`): {e.description}" for e in f.evidence
    )
    return {
        "title": f.title,
        "program": program.name,
        "platform": program.platform,
        "asset": f.asset,
        "parameter": f.parameter or "n/a",
        "vuln_class": f.vuln_class,
        "severity": f.severity,
        "cvss_vector": f.cvss_vector or "not provided",
        "summary": f.summary or "_(missing)_",
        "impact": f.impact or "_(missing)_",
        "prerequisites": f.prerequisites or "None beyond a standard account.",
        "repro_steps": steps,
        "evidence": ev or "_(none attached)_",
        "remediation": f.remediation or "_(not provided)_",
        "finding_id": str(f.id),
    }


def render_report(
    repo: FindingsRepo,
    finding_id: int,
    program: ProgramConfig,
    template_path: str | Path,
    *,
    draft: bool = False,
) -> str:
    """Render markdown. Refuses incomplete findings unless ``draft`` is set."""
    problems = repo.readiness(finding_id, program.scope)
    if problems and not draft:
        raise StateError("finding not report-ready: " + "; ".join(problems))
    finding = repo.get(finding_id)
    template = Path(template_path).read_text(encoding="utf-8")
    values = _values(finding, program)
    unknown = {m for m in _PLACEHOLDER.findall(template) if m not in values}
    if unknown:
        raise StateError(f"template uses unknown placeholders: {sorted(unknown)}")
    out = _PLACEHOLDER.sub(lambda m: values[m.group(1)], template)
    if problems:
        out = "> DRAFT - not report-ready: " + "; ".join(problems) + "\n\n" + out
    return out
