# Report validation (gate before submitting)

**Goal:** only submit findings that are real, in scope, reproducible, non-duplicate, and well evidenced.
**Model routing:** `reviewer` (reasoning) for impact/severity/duplicate judgment on non-trivial cases; execution tier runs the mechanical checks.

## Gate
1. **Scope:** `bbh findings readiness <id>` verifies the asset passes the scope guard, then re-read the policy: is this vulnerability class or asset excluded/ineligible? Is it a known issue?
2. **Reproduce from scratch** in a fresh session following only the written steps (`findings step` entries). If you cannot, it is not ready.
3. **Impact:** state who is affected and what they gain, demonstrated rather than theorized. Downgrade or drop self-only impact, requires-victim-misconfiguration, and "best practice" gaps unless the policy rewards them.
4. **Severity:** justify with the program's rating system (e.g. CVSS vector if used). Do not inflate.
5. **Duplicates:** `readiness` flags same endpoint/class/parameter in your own database; also check the program's public hacktivity/disclosed reports and your notes. If duplicate of your own earlier finding: `bbh findings duplicate <id> --of <orig>`.
6. **Evidence:** exchanges are redacted (tokens, cookies, JWTs, AWS key ids); hashes verify (`readiness` checks files exist and match); no real third-party data retained.
7. **Set status:** `bbh findings status <id> validated` (the DB refuses unless the checks above pass), then `reported` after submission; record the platform report id with `FindingsRepo.update(platform_report_id=...)`.

## Render
`bbh --program P report <id>` writes `reports/<platform>/<handle>/F<id>.md` from `templates/report.md`.
Use `--draft` to see what is missing. Paste into the platform's submission form; adapt to the program's required fields.

## After submission
Track triage outcomes with `findings status` (`triaged`, `resolved`, `duplicate`, `informative`, `not_applicable`, `wont_fix`) so the state reflects reality and informs future prioritization.
