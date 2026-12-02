import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import {
  ConfigError,
  OutOfScopeError,
  ScopeGuard,
  UrlError,
  loadProgramScope,
  normalizeUrl,
  parseProgramScope,
  parseRule,
  parseScope,
} from "../src/index.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const DATA = JSON.parse(readFileSync(new URL("../../tests/fixtures/scope_conformance.json", import.meta.url), "utf8"));
const GUARD = parseScope(DATA.scope);

for (const c of DATA.normalize) {
  test(`normalize ${JSON.stringify(c.input).slice(0, 50)}`, () => {
    if (c.error) assert.throws(() => normalizeUrl(c.input), UrlError);
    else assert.equal(normalizeUrl(c.input).url, c.expected);
  });
}

for (const c of DATA.cases) {
  test(`scope ${JSON.stringify(c.url).slice(0, 60)} -> ${c.allowed}`, () => {
    assert.equal(GUARD.check(c.url).allowed, c.allowed);
  });
}

for (const c of DATA.redirects) {
  test(`redirect ${JSON.stringify(c.location)} -> ${c.allowed}`, () => {
    assert.equal(GUARD.checkRedirect(c.from, c.location).allowed, c.allowed);
  });
}

test("exclusion wins and reports the rule", () => {
  const d = GUARD.check("https://admin.example.test/");
  assert.equal(d.allowed, false);
  assert.equal(d.rule, "admin.example.test");
});

test("require throws OutOfScopeError and check never throws", () => {
  assert.throws(() => GUARD.require("https://evil.test/"), OutOfScopeError);
  for (const junk of ["\0", "https://" + "a".repeat(5000), null, undefined, 42]) {
    assert.equal(GUARD.check(/** @type {any} */ (junk)).allowed, false);
  }
});

const BAD_SCOPES = [
  {},
  { allowed_schemes: ["https"] },
  { allowed_schemes: ["https"], in_scope: [] },
  { in_scope: ["a.test"] },
  { allowed_schemes: ["ftp"], in_scope: ["a.test"] },
  { allowed_schemes: ["https"], in_scope: ["a.test"], extra: 1 },
  { allowed_schemes: ["https"], in_scope: ["*.com"] },
  { allowed_schemes: ["https"], in_scope: ["*"] },
  { allowed_schemes: ["https"], in_scope: ["a.*.test"] },
  { allowed_schemes: ["https"], in_scope: ["*.1.2.3.4"] },
  { allowed_schemes: ["https"], in_scope: [{ host: "a.test", path_prefix: "x" }] },
  { allowed_schemes: ["https"], in_scope: [{ host: "a.test", ports: [0] }] },
  { allowed_schemes: ["https"], in_scope: [{ host: "a.test", bogus: 1 }] },
  { allowed_schemes: ["https"], in_scope: [42] },
  null,
];
for (const [i, bad] of BAD_SCOPES.entries()) {
  test(`invalid scope config #${i} fails closed`, () => {
    assert.throws(() => parseScope(bad), ConfigError);
  });
}

test("guard requires in_scope rules; rule hosts are normalized", () => {
  assert.throws(() => new ScopeGuard([]), ConfigError);
  assert.equal(parseRule("APP.Example.Test.").host, "app.example.test");
});

function programDict() {
  return {
    schema_version: 1,
    program: { platform: "hackerone", handle: "p", name: "P", policy_url: "https://x.test/p", status: "active", policy_reviewed: true },
    scope: structuredClone(DATA.scope),
  };
}

test("program gates fail closed", () => {
  assert.equal(parseProgramScope(programDict()).handle, "p");
  /** @type {((d: any) => void)[]} */
  const mutations = [
    (d) => (d.program.status = "unconfigured"),
    (d) => (d.program.policy_reviewed = false),
    (d) => (d.program.platform = "bugcrowd"),
    (d) => (d.program.name = "REPLACE_ME"),
    (d) => (d.schema_version = 2),
    (d) => delete d.scope,
    (d) => (d.program.extra = 1),
  ];
  for (const mutate of mutations) {
    const d = programDict();
    mutate(d);
    assert.throws(() => parseProgramScope(d), ConfigError);
  }
});

test("shipped templates never load", () => {
  for (const p of ["hackerone", "intigriti", "yeswehack"]) {
    const file = new URL(`../../programs/${p}/_template/program.yaml`, import.meta.url);
    assert.throws(() => loadProgramScope(fileURLToPath(file)), /placeholders/);
  }
  assert.throws(() => loadProgramScope(join(here, "does-not-exist.yaml")), ConfigError);
});

test("CLI: scope-check honours the program and fails closed on a bad one", () => {
  const dir = mkdtempSync(join(tmpdir(), "bbh-"));
  const good = join(dir, "program.yaml");
  writeFileSync(good, YAML.stringify(programDict()));
  const cli = fileURLToPath(new URL("../bin/bbh-js.mjs", import.meta.url));
  const ok = spawnSync(process.execPath, [cli, "scope-check", "--program", good, "https://app.example.test/"], { encoding: "utf8" });
  assert.equal(ok.status, 0);
  const out = spawnSync(process.execPath, [cli, "scope-check", "--program", good, "https://evil.test/"], { encoding: "utf8" });
  assert.equal(out.status, 1);
  const bad = spawnSync(process.execPath, [cli, "scope-check", "--program", join(dir, "missing.yaml"), "https://app.example.test/"], { encoding: "utf8" });
  assert.equal(bad.status, 2);
  assert.equal(bad.stdout, "");
});
