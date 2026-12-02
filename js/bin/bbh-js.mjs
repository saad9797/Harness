#!/usr/bin/env node
// Offline analysis CLI. Reads local files only; makes no network requests.
//   node js/bin/bbh-js.mjs analyze <file...> [--program program.yaml] [--base-url URL] [--out out.json]
//   node js/bin/bbh-js.mjs scope-check --program program.yaml <url...>
import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { analyzeBundle } from "../src/bundle.js";
import { loadProgramScope } from "../src/scope.js";
import { resolveLocation } from "../src/urlnorm.js";

const USAGE =
  "usage: bbh-js analyze <file...> [--program P] [--base-url URL] [--out F]\n       bbh-js scope-check --program P <url...>";

/**
 * @param {import("../src/scope.js").ScopeGuard|null} guard
 * @param {string|undefined} baseUrl
 * @param {string} path
 */
function tag(guard, baseUrl, path) {
  /** @type {string|null} */
  let absolute = null;
  try {
    absolute = /^https?:\/\//.test(path) ? path : baseUrl ? resolveLocation(baseUrl, path) : null;
  } catch {
    absolute = null;
  }
  const inScope = guard && absolute ? guard.check(absolute).allowed : null; // null = not checked
  return { absolute, inScope };
}

function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      program: { type: "string" },
      "base-url": { type: "string" },
      out: { type: "string" },
    },
  });
  const [cmd, ...args] = positionals;
  // Fail closed: if a program is named it must load, otherwise nothing is produced.
  const guard = values.program ? loadProgramScope(values.program).scope : null;

  if (cmd === "scope-check") {
    if (!guard) throw new Error("scope-check requires --program");
    let bad = 0;
    for (const url of args) {
      const d = guard.check(url);
      if (!d.allowed) bad += 1;
      console.log(`${d.allowed ? "IN " : "OUT"} ${url}  [${d.reason}${d.rule ? " | " + d.rule : ""}]`);
    }
    return bad ? 1 : 0;
  }

  if (cmd === "analyze" && args.length) {
    const reports = args.map((file) => {
      const report = analyzeBundle(readFileSync(file, "utf8"), file);
      const baseUrl = values["base-url"];
      return {
        ...report,
        scope_checked: Boolean(guard),
        endpoints: report.endpoints.map((e) => ({ ...e, ...tag(guard, baseUrl, e.path) })),
        routes: report.routes.map((r) => ({ ...r, ...tag(guard, baseUrl, r.path) })),
        urls: report.urls.map((u) => ({ url: u, ...tag(guard, baseUrl, u) })),
      };
    });
    const json = JSON.stringify(reports, null, 2);
    if (values.out) writeFileSync(values.out, json);
    else console.log(json);
    return 0;
  }

  console.error(USAGE);
  return 2;
}

try {
  process.exitCode = main();
} catch (err) {
  console.error(`error: ${/** @type {Error} */ (err).message}`);
  process.exitCode = 2;
}
