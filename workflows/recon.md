# Reconnaissance

**Goal:** build an accurate, in-scope map of the attack surface and rank it. Passive and low-volume first.
**Model routing:** prioritization = reasoning; running fetches/ingest = execution; formatting lists = light.

## Steps
1. **Seed the inventory from the policy.** Add only the assets the policy lists:
   `bbh --program P inventory add https://app.example.com/ --source policy`
   Out-of-scope URLs are stored but flagged and never fetched (`inventory list --all` shows them).
2. **Fetch entry points** (rate/concurrency/method limits come from `program.yaml`):
   `bbh --program P fetch https://app.example.com/ --links`
   `--links` adds discovered links to the inventory; each is scope-tagged on insert.
3. **Passive response review.** `fetch` prints observations (missing headers, cookie flags, error signatures, source-map references). Treat as leads; add worthwhile ones with `bbh lead add`.
4. **Frontend analysis (offline).** Save JS bundles from your browser/Burp, then:
   `node js/bin/bbh-js.mjs analyze app.js --program P --base-url https://app.example.com/ --out analysis.json`
   Review `endpoints`, `routes`, masked `secrets`, `sourceMaps`. Ingest in-scope absolute URLs with `inventory add --file`.
5. **Deduplicate.** `inventory list --unique` collapses `/users/1`, `/users/2` into one signature so you test shapes, not instances.
6. **Prioritize (reasoning tier).** Rank surfaces by: auth/permission boundaries, object-id parameters, file/URL inputs, admin/internal-looking routes, legacy versions, third-party integrations. One `bbh lead add --priority 1..5 --area ...` per hypothesis, with rationale.

## Output
Inventory in SQLite; prioritized leads; `bbh lead gaps recon` empty for in-scope hosts.

## Do not
Port scan, brute-force directories/subdomains, or crawl faster than the configured limits. If the policy permits broader enumeration, encode the limit in `program.yaml` first.
