# Bug bounty research harness

Authorized security research only (HackerOne / Intigriti / YesWeHack programs the user is enrolled in).
Reusable tools live in `src/bbh` (Python) and `js/` (Node). Everything program-specific lives in `programs/`.

## Hard rules
1. **Scope first.** No request, probe, or tool run on an asset until `bbh --program <file> scope check <url>` says IN. Never write request code that bypasses `ScopedClient` / `ScopeGuard`.
2. **Fail closed.** A missing, invalid, templated (`REPLACE_ME`), or un-reviewed program config means stop and ask the user. Never invent scope, headers, rate limits, or allowed methods; unknown policy = open question for the user.
3. **No uncontrolled scanning.** Only the configured rate, concurrency, methods, and budget. No brute force, fuzzing floods, DoS, or mass enumeration beyond what `program.yaml` explicitly allows.
4. **Minimal impact.** Use researcher-owned accounts. Prove impact with the least data; stop and report if real user data is reached. Redact secrets in evidence.
5. **Leads are not findings.** Output of `analyze_response` / bundle analysis is a hypothesis; a finding needs a reproduced impact, evidence, and a clean `bbh findings readiness`.

## Research workflow
recon -> authentication -> authorization -> API -> business logic -> report validation. Playbooks: `workflows/`. Record state as you go (`bbh inventory`, `bbh lead`, `bbh findings`); check duplicates before reporting; render reports from `templates/report.md`.

## Model routing (see `config/models.yaml`, `workflows/orchestration.md`)
Opus plans and reviews (strategy, vuln analysis, prioritization, architecture); Sonnet executes approved plans (code, workflows, test fixes); Haiku does small bounded tasks, in parallel when independent. Never silently substitute a model: if the configured one is unavailable, say so.

## Coding standards
- Python 3.11+, `mypy --strict`, `ruff`; Node ESM + JSDoc checked by `tsc --checkJs`, `eslint`.
- Python and Node scope logic must stay in lockstep: change `tests/fixtures/scope_conformance.json` first, then both implementations.
- Small modules, explicit errors (no silent fallbacks), no program-specific values in reusable code, no new dependencies without need.
- Every utility gets unit tests; safety checks get negative tests.
- **Done = `./scripts/verify.ps1` passes** (tests + lint + type check, Python and Node).

## Layout
`src/bbh` core | `js/` Node tools | `programs/<platform>/<handle>/` config (git-ignored) | `workflows/` playbooks | `templates/` report | `state/` SQLite | `evidence/`, `reports/` outputs (git-ignored) | `.claude/agents/` model-tier subagents
