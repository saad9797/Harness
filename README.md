# Bug bounty research harness

A program-aware, scope-enforcing toolkit for **authorized** research on HackerOne, Intigriti and YesWeHack
programs. It is deliberately not a scanner: every network action goes through one scope guard and the
limits *you* copy from the program policy.

- Python (`src/bbh`): scope guard, scoped HTTP client, URL inventory, response analysis, dedupe, evidence, findings DB (SQLite), report rendering, model routing, `bbh` CLI.
- Node (`js/`): scope guard (same rules, same test fixture), JS bundle / frontend route / API endpoint analysis. Offline: reads local files, makes no requests.
- `programs/`: per-platform templates and your real program folders (git-ignored). Nothing program-specific lives in reusable code.
- `workflows/`: recon, authentication, authorization, API, business logic, report validation, model orchestration.

## Setup (Windows PowerShell)

Requires Python 3.11+ and Node.js 22+.

```powershell
cd "C:\path\to\this\repo"
py -3.11 -m venv .venv            # or: python -m venv .venv
.\.venv\Scripts\Activate.ps1      # if blocked: Set-ExecutionPolicy -Scope Process Bypass
python -m pip install -e ".[dev]"
npm install
.\scripts\verify.ps1              # expect: VERIFY OK
```

`verify.ps1` is the single verification command: ruff (lint + format), mypy `--strict`, pytest, eslint,
`tsc --checkJs`, node tests, and a check that `.claude/agents` match `config/models.yaml`. It exits non-zero on any failure.

## Configure a program

The templates intentionally **cannot load**: they contain `REPLACE_ME`, `status: unconfigured`, `policy_reviewed: false`.

```powershell
Copy-Item -Recurse programs\hackerone\_template programs\hackerone\<handle>
notepad programs\hackerone\<handle>\program.yaml    # scope, limits, headers - copy from the policy page
notepad programs\hackerone\<handle>\policy.md       # human record of the rules
```

Fill in only what the policy states. Then set `status: active` and `policy_reviewed: true` and validate:

```powershell
$env:BBH_PROGRAM = "programs\hackerone\<handle>\program.yaml"     # or pass --program each time
bbh scope validate
bbh scope check https://app.example.com/ https://other.example.com/
```

The loader refuses (exit code 2) when: the file is missing/invalid YAML, any placeholder remains, status is not
`active`, the policy is not marked reviewed, scope/limits are missing, or any key is unknown. There are no built-in defaults for
rate limit, concurrency, timeout, methods, user-agent or headers; `required_headers` is empty unless you add what the policy requires.

Scope rule forms (`scope.in_scope` / `scope.out_of_scope`; exclusions always win):

```yaml
scope:
  allowed_schemes: [https]
  in_scope:
    - app.example.com                                 # exact host
    - { host: "*.example.com" }                       # any subdomain, NOT example.com itself
    - { host: api.example.com, path_prefix: /v2 }     # path subtree (segment boundary)
    - { host: example.com, ports: [8443] }            # non-default port
  out_of_scope:
    - { host: admin.example.com }
    - { host: app.example.com, path_prefix: /logout }
```

URLs are normalized before matching (case, trailing dot, default ports, IDNA, dot-segments, percent-encoding). Rejected outright:
userinfo (`a@b`), backslashes/whitespace, IPv6 and ambiguous IPs (`127.1`, `0x7f.1`), encoded slashes (`%2f`), bad ports.
Redirects are followed manually and every hop is re-checked; an out-of-scope hop is never requested.

## Daily use

```powershell
# Inventory and passive review (only in-scope URLs are ever fetched)
bbh inventory add https://app.example.com/ --source policy
bbh fetch https://app.example.com/ --links
bbh inventory list --unique
bbh inventory export --format csv > inventory.csv

# Frontend analysis (offline) of bundles saved from the browser/Burp
node js\bin\bbh-js.mjs analyze .\bundles\app.js --program $env:BBH_PROGRAM --base-url https://app.example.com/ --out analysis.json

# Research state
bbh lead add --title "IDOR on /api/orders/{id}" --area authorization --priority 1 --asset https://app.example.com/api/orders/1
bbh lead list
bbh lead gaps authorization

# Findings
bbh findings add --title "IDOR on orders" --vuln-class IDOR --asset https://app.example.com/api/orders/1 --parameter id --severity high --summary "..." --impact "..."
bbh findings step 1 "Log in as account A"
bbh findings evidence 1 .\burp-export.png --description "B's order returned to A"
bbh findings readiness 1          # scope, steps, evidence hashes, duplicates, severity
bbh findings status 1 validated   # refused unless readiness is clean
bbh report 1                      # -> reports\<platform>\<handle>\F1.md ; add --draft to preview gaps
```

Using it from Python: `ScopedClient(load_program(path)).request(url)`; Burp stays your manual tool. Use Burp's throttling to match the program limits.

State: `state\research.sqlite` (override with `--db` / `BBH_DB`). Evidence: `evidence\<program>\F<id>\` (redacted, sha256-tracked). All git-ignored.

## Model routing

`config\models.yaml` maps tiers (reasoning/execution/light = Opus/Sonnet/Haiku by default) to model ids and task types to tiers.
`.claude\agents\` has `planner` + `reviewer` (reasoning), `implementer` (execution), `light-worker` (light).

```powershell
bbh models resolve implementation                         # which model for a task type
bbh models pipeline                                        # plan -> execute -> review chain
bbh models resolve research_strategy --available sonnet    # errors: no silent substitution
bbh models sync-agents                                     # after editing models.yaml
```

See `workflows\orchestration.md`. The harness resolves and validates routing; Claude Code applies the model per subagent.

## Tests

```powershell
.\scripts\verify.ps1                                  # everything
python -m pytest tests\test_scope.py                   # one file
npm test                                               # Node only
```

The scope guard is checked in both languages against `tests\fixtures\scope_conformance.json`; change that file first
when changing scope behaviour.

## Limits (be aware)

- Scope checks are on URLs/hostnames; the client does not pin DNS results, so a hostname resolving to an unexpected IP is not detected.
- Node bundle analysis is regex-based (no AST): good for leads, expect misses and false positives.
- `bbh fetch` is GET/HEAD/OPTIONS-style by default via config; state-changing methods work only if you enable them in `allowed_methods`.
- Platform report fields differ per program; `templates\report.md` is a neutral base to adapt.
