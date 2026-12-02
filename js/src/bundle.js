// JavaScript bundle analysis: URLs, source maps, chunks, secret-looking strings, endpoints, routes.
// Offline and read-only. Secret-looking values are MASKED in the output; they are leads, and many
// (e.g. public client keys) are intentionally exposed - verify against the program policy.
import { extractEndpoints, lineLocator } from "./endpoints.js";
import { extractRoutes } from "./routes.js";

const SECRET_PATTERNS = /** @type {[string, RegExp][]} */ ([
  ["aws_access_key_id", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ["google_api_key", /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ["slack_token", /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g],
  ["github_token", /\bgh[pousr]_[0-9A-Za-z]{36,}\b/g],
  ["jwt", /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*\b/g],
  ["private_key_block", /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g],
  [
    "generic_credential_assignment",
    /\b(?:api[_-]?key|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password)["']?\s*[:=]\s*["']([^"'\s]{8,})["']/gi,
  ],
]);

/** @param {string} value */
export function mask(value) {
  if (value.length <= 8) return "*".repeat(value.length);
  return `${value.slice(0, 4)}…${value.slice(-2)} (len ${value.length})`;
}

/**
 * @typedef {object} BundleReport
 * @property {string} file
 * @property {number} bytes
 * @property {string[]} urls
 * @property {string[]} sourceMaps
 * @property {string[]} chunks
 * @property {{kind: string, preview: string, line: number}[]} secrets
 * @property {ReturnType<typeof extractEndpoints>} endpoints
 * @property {ReturnType<typeof extractRoutes>} routes
 */

/**
 * @param {string} source
 * @param {string} [file]
 * @returns {BundleReport}
 */
export function analyzeBundle(source, file = "<memory>") {
  const lineOf = lineLocator(source);
  const urls = new Set();
  for (const m of source.matchAll(/https?:\/\/[^\s"'`<>\\)]+/g)) {
    urls.add(m[0].replace(/[.,;]+$/, ""));
  }
  const sourceMaps = [...source.matchAll(/\/\/[#@]\s*sourceMappingURL=(\S+)/g)].map((m) => m[1]);
  const chunks = new Set();
  for (const m of source.matchAll(/["'`]([\w./-]*[\w-]+\.[0-9a-f]{6,}\.(?:chunk\.)?js)["'`]/g)) chunks.add(m[1]);
  for (const m of source.matchAll(/["'`]((?:\.?\/)?(?:static|_next|assets)\/[\w./\-[\]]+\.js)["'`]/g)) chunks.add(m[1]);

  /** @type {BundleReport["secrets"]} */
  const secrets = [];
  for (const [kind, rx] of SECRET_PATTERNS) {
    for (const m of source.matchAll(rx)) {
      secrets.push({ kind, preview: mask(m[1] ?? m[0]), line: lineOf(m.index ?? 0) });
    }
  }

  return {
    file,
    bytes: Buffer.byteLength(source),
    urls: [...urls].sort(),
    sourceMaps,
    chunks: [...chunks].sort(),
    secrets,
    endpoints: extractEndpoints(source),
    routes: extractRoutes(source),
  };
}
