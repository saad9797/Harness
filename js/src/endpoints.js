// API endpoint extraction from JavaScript source. Static, regex based, offline: it reads text
// and never performs requests. Output is a list of leads to verify manually.

/**
 * @typedef {object} Endpoint
 * @property {string|null} method
 * @property {string} path      template expressions are rewritten to {param}
 * @property {string} kind      fetch | http-client | xhr | api-string
 * @property {number} line
 */

const STATIC_EXT = /\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|map|mp4|mp3|pdf)(?:[?#]|$)/i;
// Named group so the backreference stays correct wherever QUOTED is embedded.
const QUOTED = String.raw`(?<q>["'\`])((?:\\.|(?!\k<q>)[^\n\\])*)\k<q>`;
const METHODS = "get|post|put|patch|delete|head|options";

/** @param {string} raw */
function cleanPath(raw) {
  return raw.replace(/\$\{[^}]*\}/g, "{param}").trim();
}

/** @param {string} path */
function plausible(path) {
  if (!path || path.length > 300 || /\s/.test(path)) return false;
  if (STATIC_EXT.test(path)) return false;
  return path.startsWith("/") || /^https?:\/\//.test(path) || /^[\w.-]+\/[\w./{}-]+/.test(path);
}

/**
 * @param {string} source
 * @returns {(index: number) => number}
 */
export function lineLocator(source) {
  const starts = [0];
  for (let i = 0; i < source.length; i++) if (source[i] === "\n") starts.push(i + 1);
  return (index) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

/**
 * @param {string} source
 * @returns {Endpoint[]}
 */
export function extractEndpoints(source) {
  const lineOf = lineLocator(source);
  /** @type {Map<string, Endpoint>} */
  const found = new Map();
  /**
   * @param {string|null} method
   * @param {string} rawPath
   * @param {string} kind
   * @param {number} index
   */
  const add = (method, rawPath, kind, index) => {
    const path = cleanPath(rawPath);
    if (!plausible(path)) return;
    const m = method ? method.toUpperCase() : null;
    const key = `${m ?? "*"} ${path}`;
    const existing = found.get(key);
    if (!existing) found.set(key, { method: m, path, kind, line: lineOf(index) });
  };

  const fetchRe = new RegExp(String.raw`\bfetch\(\s*${QUOTED}(?:\s*,\s*\{([^}]*)\})?`, "g");
  for (const m of source.matchAll(fetchRe)) {
    const opts = m[3] ?? "";
    const method = /method\s*:\s*["'`](\w+)["'`]/i.exec(opts)?.[1] ?? "GET";
    add(method, m[2], "fetch", m.index ?? 0);
  }

  const clientRe = new RegExp(
    String.raw`\b(?:axios|http|\$http|api|client|request|instance|apiClient|httpClient)\s*\.\s*(${METHODS})\s*\(\s*${QUOTED}`,
    "gi",
  );
  for (const m of source.matchAll(clientRe)) add(m[1], m[3], "http-client", m.index ?? 0);

  const xhrRe = new RegExp(String.raw`\.open\(\s*["'](${METHODS})["']\s*,\s*${QUOTED}`, "gi");
  for (const m of source.matchAll(xhrRe)) add(m[1], m[3], "xhr", m.index ?? 0);

  const apiStringRe = new RegExp(
    String.raw`(["'\`])((?:https?:\/\/[^"'\`\s/]+)?\/(?:api|rest|graphql|gql|rpc|ajax|internal|_next\/data|v\d+)(?:\/[^"'\`\s]*)?)\1`,
    "g",
  );
  for (const m of source.matchAll(apiStringRe)) add(null, m[2], "api-string", m.index ?? 0);

  // A bare api-string hit is redundant once a method-bearing call for the same path exists.
  const withMethod = new Set([...found.values()].filter((e) => e.method).map((e) => e.path));
  const unique = [...found.values()].filter((e) => e.method || !withMethod.has(e.path));
  return unique.sort((a, b) => a.path.localeCompare(b.path) || (a.method ?? "").localeCompare(b.method ?? ""));
}
