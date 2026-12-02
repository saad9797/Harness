# Authentication testing

**Goal:** find flaws in how identity is established and sessions are managed.
**Model routing:** hypothesis design/review = reasoning; Burp-assisted execution and notes = execution.
**Preconditions:** only accounts you registered yourself; check the policy on account creation, email use, and lockout/brute-force testing (credential guessing is commonly prohibited - confirm).

## Checklist (record each in coverage: `area=authentication`)
- **Registration/login:** user enumeration via responses/timing/status differences; weak or missing verification of email/phone; case/Unicode normalization collisions (`Admin@` vs `admin@`).
- **Password reset / email change:** token entropy and expiry, token reuse, host-header-controlled links, token leakage in Referer or logs, reset not invalidating sessions.
- **Session handling:** cookie flags (`bbh fetch` shows Secure/HttpOnly/SameSite), session fixation (id unchanged after login), logout/invalidate server-side, concurrent sessions after password change.
- **MFA:** step skipping (call post-MFA endpoint directly), code reuse, rate limiting *within the policy's limits*, backup-code handling.
- **OAuth/SSO:** `redirect_uri` validation, `state` presence/binding, code reuse, account linking takeover (pre-registration).
- **Tokens (JWT etc.):** signature/alg checks, `exp` enforcement, audience confusion, secrets present in bundles.

## Method
1. Drive the flow manually in Burp; keep traffic within the program's rate limit (set Burp throttling accordingly).
2. When a request is worth keeping, replay through `bbh fetch` (GET/HEAD/OPTIONS unless `allowed_methods` says more) or save the exchange as evidence.
3. For each anomaly: `bbh lead add --area authentication ...`, then validate with the report-validation workflow.

## Stop if
Testing would lock out or affect accounts you do not own, or send messages to third parties.
