# Workflows

Playbooks for each phase. They describe *how to investigate*, not what is allowed: scope, limits, and
ineligible classes always come from the active program's `program.yaml` / `policy.md`.

| Phase | File |
|---|---|
| Model delegation (plan -> execute -> review) | [orchestration.md](orchestration.md) |
| Reconnaissance | [recon.md](recon.md) |
| Authentication | [authentication.md](authentication.md) |
| Authorization | [authorization.md](authorization.md) |
| API testing | [api-testing.md](api-testing.md) |
| Business logic | [business-logic.md](business-logic.md) |
| Report validation | [report-validation.md](report-validation.md) |

Common preconditions for every phase:
1. `bbh --program <program.yaml> scope validate` succeeds (this also proves the policy was marked reviewed).
2. The policy section relevant to the phase has been re-read (testing rules, ineligible classes).
3. You have a written objective and stop conditions (use `templates/investigation-plan.md`).

Common stop conditions: scope doubt; unexpected real-user data; error rates or latency that suggest you are
degrading the service; the policy forbids the technique. Stop, record a lead/note, ask the user.

Tracking: each phase records its coverage with `bbh lead ...` and the `coverage` table
(`Research.set_coverage`), so `bbh lead gaps <area>` shows what is still untested.
