# Authorization testing (IDOR / BOLA / BFLA / privilege escalation)

**Goal:** show that user A can do or see something only user B/admin should.
**Model routing:** designing the test matrix and judging impact = reasoning; executing the matrix = execution.
**Preconditions:** TWO accounts you own (A, B) per privilege level the program lets you create. Never use another real user's identifiers or data.

## Build the matrix
Rows = object-bearing endpoints from the inventory (`inventory list --unique`), columns = actors
(anonymous, A, B, low-priv role, admin if you legitimately have one) x actions (read, create, update, delete, list/search, export).

## Checks
- **Horizontal (IDOR/BOLA):** as A, reference B's object ids (numeric, UUID, slugs, ids in body/headers/GraphQL variables). Try the id in every place the app accepts it.
- **Vertical (BFLA):** call admin/role-gated functions with a low-privilege session; compare against UI-hidden routes found in bundles (`routes`, `endpoints`).
- **Method/verb tampering** and **version drift** (`/v1` vs `/v2`) where the policy allows the methods.
- **Mass assignment:** extra fields (`role`, `owner_id`, `is_admin`) on your *own* object's create/update.
- **Indirect references:** export/report/download/share-link endpoints; signed URL scope; tenant/org id swaps.
- **State-dependent:** access after role downgrade, after removal from an org, after logout.

## Proof standard
Show A obtaining B's *test* data, or performing an action on B's object, with request/response pairs for both
the control (A on A's object) and the attack. Use only your own test data as the target. Stop at first proof; do not enumerate other ids.

## Record
`bbh findings add ...`, attach redacted exchanges as evidence, and check `bbh findings readiness <id>` (flags duplicates by endpoint/class/parameter).
