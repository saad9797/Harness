// Frontend route extraction (React Router, Vue Router, Angular, Next.js chunks, imperative navigation).
import { lineLocator } from "./endpoints.js";

/**
 * @typedef {object} Route
 * @property {string} path
 * @property {string} kind   route-object | jsx-route | next-chunk | next-manifest | navigation
 * @property {number} line
 */

/** @param {string} raw */
const clean = (raw) => raw.replace(/\$\{[^}]*\}/g, "{param}").trim();

/**
 * @param {string} source
 * @returns {Route[]}
 */
export function extractRoutes(source) {
  const lineOf = lineLocator(source);
  /** @type {Map<string, Route>} */
  const found = new Map();
  /**
   * @param {string} rawPath
   * @param {string} kind
   * @param {number} index
   */
  const add = (rawPath, kind, index) => {
    const path = clean(rawPath);
    if (!path || path.length > 200 || /\s/.test(path)) return;
    if (!found.has(path)) found.set(path, { path, kind, line: lineOf(index) });
  };

  // { path: "/x", component: ... } / { path: "x", element: ... } / loadChildren / redirectTo
  const objRe = /\bpath\s*:\s*(["'`])([^"'`\n]*)\1/g;
  for (const m of source.matchAll(objRe)) {
    const p = m[2];
    const idx = m.index ?? 0;
    const objStart = Math.max(source.lastIndexOf("{", idx), idx - 200);
    const objEnd = source.indexOf("}", idx);
    const body = source.slice(objStart, objEnd === -1 ? idx + 300 : Math.min(objEnd, idx + 300));
    const looksRoute = /component|element|loadChildren|children|redirectTo|bname\s*:/.test(body);
    if (p.startsWith("/") ? p.length > 0 : looksRoute && /^[\w:*\-/[\]]+$/.test(p)) {
      add(p, "route-object", idx);
    }
  }

  // <Route path="/x" ... />
  for (const m of source.matchAll(/<Route\b[^>]*?\bpath\s*=\s*\{?\s*(["'`])([^"'`\n]+)\1/g)) {
    add(m[2], "jsx-route", m.index ?? 0);
  }

  // Next.js pages router chunks: /_next/static/chunks/pages/blog/[slug]-hash.js
  for (const m of source.matchAll(/(?:_next\/)?static\/chunks\/pages\/([^"'`\s]+?)(?:-[0-9a-f]{8,})?\.js/g)) {
    const page = m[1].replace(/\/?index$/, "");
    add("/" + page, "next-chunk", m.index ?? 0);
  }
  // Next.js build manifest: "/blog/[slug]":["static/chunks/..."]
  for (const m of source.matchAll(/(["'])(\/[^"'\s]*)\1\s*:\s*\[\s*["']static\/chunks/g)) {
    add(m[2], "next-manifest", m.index ?? 0);
  }

  // Imperative navigation: router.push("/x"), navigate("/x"), history.replace("/x")
  for (const m of source.matchAll(/\b(?:push|replace|navigate|redirect)\(\s*(["'`])(\/[^"'`\n]*)\1/g)) {
    add(m[2], "navigation", m.index ?? 0);
  }

  return [...found.values()].sort((a, b) => a.path.localeCompare(b.path));
}
