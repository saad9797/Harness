import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import { analyzeBundle, extractEndpoints, extractRoutes, mask } from "../src/index.js";

const BUNDLE = `
const API = "https://api.example.test/v2";
fetch("/api/users/" + id);
fetch("/api/orders", { method: "POST", body: x });
fetch(\`/api/users/\${userId}/profile\`);
axios.get("/api/items");
apiClient.delete('/v1/items/42');
$http.put("/rest/settings", d);
xhr.open("PATCH", "/ajax/save");
const gql = "/graphql";
const img = "/static/logo.png";
const plain = "/about";
const key = "AIzaSyA1234567890abcdefghijklmnopqrstuv";
const aws = "AKIAABCDEFGHIJKLMNOP";
const cfg = { apiKey: "supersecretvalue123", other: "short" };
const router = createBrowserRouter([
  { path: "/dashboard", element: <Dash/> },
  { path: "/users/:id", element: <User/>, children: [{ path: "settings", element: <S/> }] },
]);
const ng = [{ path: 'admin/panel', component: AdminComponent }, { path: 'x', y: 1 }];
<Route path="/billing" element={<B/>} />
router.push("/account/security");
navigate(\`/team/\${slug}\`);
l("static/chunks/pages/blog/[slug]-0123456789abcdef.js");
l("/_next/static/chunks/pages/settings/index-0123456789abcdef.js");
var m = {"/pricing":["static/chunks/pages/pricing.js"]};
a("main.abc123def.chunk.js");
//# sourceMappingURL=app.js.map
`;

/**
 * @param {{path: string, method?: string|null, kind?: string, line?: number}[]} list
 * @param {string} path
 */
const byPath = (list, path) => list.find((e) => e.path === path);

test("endpoints: fetch/axios/xhr/api-string with methods and templated params", () => {
  const eps = extractEndpoints(BUNDLE);
  assert.equal(byPath(eps, "/api/orders")?.method, "POST");
  assert.equal(byPath(eps, "/api/users/{param}/profile")?.kind, "fetch");
  assert.equal(byPath(eps, "/api/items")?.method, "GET");
  assert.equal(byPath(eps, "/v1/items/42")?.method, "DELETE");
  assert.equal(byPath(eps, "/rest/settings")?.method, "PUT");
  assert.equal(byPath(eps, "/ajax/save")?.method, "PATCH");
  assert.ok(byPath(eps, "/graphql"));
  assert.ok(byPath(eps, "https://api.example.test/v2"));
  assert.equal(byPath(eps, "/static/logo.png"), undefined, "static assets are skipped");
  assert.ok(eps.every((e) => e.line >= 1));
  assert.equal(byPath(eps, "/api/orders")?.line, 4);
});

test("endpoints: deduplicates identical method+path", () => {
  const eps = extractEndpoints('fetch("/api/a"); fetch("/api/a"); axios.get("/api/a");');
  assert.equal(eps.filter((e) => e.path === "/api/a" && e.method === "GET").length, 1);
});

test("routes: router objects, angular, JSX, navigation, next.js", () => {
  const paths = extractRoutes(BUNDLE).map((r) => r.path);
  for (const expected of [
    "/dashboard", "/users/:id", "settings", "admin/panel", "/billing",
    "/account/security", "/team/{param}", "/blog/[slug]", "/settings", "/pricing",
  ]) {
    assert.ok(paths.includes(expected), `missing route ${expected}; got ${paths.join(", ")}`);
  }
  assert.ok(!paths.includes("x"), "non-route 'path' keys are ignored");
});

test("bundle: urls, source maps, chunks, masked secrets, line numbers", () => {
  const r = analyzeBundle(BUNDLE, "app.js");
  assert.ok(r.urls.includes("https://api.example.test/v2"));
  assert.deepEqual(r.sourceMaps, ["app.js.map"]);
  assert.ok(r.chunks.includes("main.abc123def.chunk.js"));
  const kinds = r.secrets.map((s) => s.kind);
  assert.ok(kinds.includes("google_api_key") && kinds.includes("aws_access_key_id"));
  assert.ok(kinds.includes("generic_credential_assignment"));
  const serialized = JSON.stringify(r.secrets);
  assert.ok(!serialized.includes("AKIAABCDEFGHIJKLMNOP"), "secrets must be masked");
  assert.ok(!serialized.includes("supersecretvalue123"), "secrets must be masked");
  assert.equal(r.secrets.find((s) => s.kind === "aws_access_key_id")?.line, 14);
});

test("mask hides values", () => {
  assert.equal(mask("short"), "*****");
  assert.match(mask("abcdefghijklmnop"), /^abcd….. \(len 16\)$/);
});

test("analysis of empty input is empty, not an error", () => {
  const r = analyzeBundle("");
  assert.deepEqual([r.urls, r.endpoints, r.routes, r.secrets], [[], [], [], []]);
});

test("CLI analyze tags scope when a program is given and leaves null otherwise", () => {
  const dir = mkdtempSync(join(tmpdir(), "bbh-"));
  const js = join(dir, "app.js");
  writeFileSync(js, 'fetch("/api/a"); fetch("https://evil.test/api/b");');
  const prog = join(dir, "program.yaml");
  writeFileSync(
    prog,
    YAML.stringify({
      schema_version: 1,
      program: { platform: "hackerone", handle: "p", name: "P", policy_url: "https://x.test", status: "active", policy_reviewed: true },
      scope: { allowed_schemes: ["https"], in_scope: ["app.example.test"] },
    }),
  );
  const cli = fileURLToPath(new URL("../bin/bbh-js.mjs", import.meta.url));
  const run = (/** @type {string[]} */ ...a) => spawnSync(process.execPath, [cli, "analyze", js, ...a], { encoding: "utf8" });

  const scoped = JSON.parse(run("--program", prog, "--base-url", "https://app.example.test/").stdout)[0];
  const tags = Object.fromEntries(scoped.endpoints.map((/** @type {any} */ e) => [e.path, e.inScope]));
  assert.deepEqual(tags, { "/api/a": true, "https://evil.test/api/b": false });
  assert.equal(scoped.scope_checked, true);

  const unchecked = JSON.parse(run().stdout)[0];
  assert.equal(unchecked.scope_checked, false);
  assert.ok(unchecked.endpoints.every((/** @type {any} */ e) => e.inScope === null));

  const bad = run("--program", join(dir, "nope.yaml"));
  assert.equal(bad.status, 2);
  assert.equal(bad.stdout, "");
});
