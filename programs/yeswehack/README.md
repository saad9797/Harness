# YesWeHack programs

Layout:

```
programs/yeswehack/
  _template/            tracked; copy this, never edit it in place
    program.yaml        machine-readable scope + testing limits (placeholders)
    policy.md           human policy record (placeholders)
  <handle>/             your real program folder (git-ignored)
    program.yaml
    policy.md
    notes.md            program-specific observations (optional)
```

Setup: `Copy-Item -Recurse programs/yeswehack/_template programs/yeswehack/<handle>` then
fill both files from the program's policy page, set `status: active` and
`policy_reviewed: true`, and run `bbh --program programs/yeswehack/<handle>/program.yaml scope validate`.

This repository intentionally ships no real program scope, headers, or limits for YesWeHack.
Report fields and rating systems differ per program; follow the policy and the platform's
current submission form rather than this template when they disagree.
