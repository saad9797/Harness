# API testing (REST / GraphQL)

**Goal:** understand the API contract from evidence, then test input handling and data exposure within limits.
**Model routing:** contract inference and hypothesis ranking = reasoning; request execution/recording = execution.

## Steps
1. **Build the contract from evidence only:** `bbh-js analyze` endpoints (method, path templates with `{param}`), OpenAPI/Swagger or GraphQL docs *if the app itself serves them to normal users*, traffic captured in Burp. Add as inventory entries and leads.
2. **Baseline each endpoint** with a normal authenticated request as your own account. Record status, shape, `fingerprint` (`bbh fetch` output) so deviations stand out.
3. **Test per endpoint (one variable at a time):**
   - Input: type/length/encoding mismatches, unexpected content types, boundary values; observe errors (`error_signature` observations) and parser differences.
   - Data exposure: fields returned beyond what the UI shows; excessive data in list/search; verbose errors; debug parameters.
   - Auth on every method and version (hand off to the authorization workflow for object/function checks).
   - Injection classes appropriate to the sink (SQL/NoSQL/SSTI/SSRF/command): use minimal, non-destructive proofs (e.g. a single benign differential or an out-of-band callback you control **if the policy permits it**).
   - Rate/abuse controls only up to the policy's limit; never to the point of degradation.
   - GraphQL: introspection availability, field-level auth, batching/alias limits (within limits), query depth.
4. **Keep the budget honest:** `testing.max_requests` and `rate_limit_rps` are enforced by the client; if you need more, ask the program and update the config, do not bypass.

## Notes
- State-changing methods (POST/PUT/PATCH/DELETE) are rejected by default configs; enable them in `allowed_methods` only if the policy allows testing writes, and test on objects you own.
- Convert each confirmed issue to a finding; store the exact (redacted) request/response pair as evidence.
