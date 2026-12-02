// Strict URL normalization. Mirror of src/bbh/urlnorm.py; both are verified against
// tests/fixtures/scope_conformance.json. Anything ambiguous is rejected (fail closed).
import { domainToASCII } from "node:url";

export const DEFAULT_PORTS = /** @type {Record<string, number>} */ ({ http: 80, https: 443 });

export class UrlError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = "UrlError";
  }
}

const URL_RE = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/;
// eslint-disable-next-line no-control-regex
const BAD_CHARS = /[\x00-\x20\x7f\\]/;
const HOST_RE = /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/;
const OCTET = "(0|[1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])";
const IPV4_RE = new RegExp(`^${OCTET}(\\.${OCTET}){3}$`);
const NUMERIC_LABEL_RE = /^(0x[0-9a-f]*|[0-9]+)$/;
const HEX2_RE = /^[0-9A-Fa-f]{2}$/;
const UNRESERVED_RE = /^[A-Za-z0-9\-._~]$/;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const ENCODER = new TextEncoder();

/**
 * @typedef {object} NormalizedUrl
 * @property {string} scheme
 * @property {string} host
 * @property {number} port
 * @property {string} path
 * @property {string} query
 * @property {boolean} isIp
 * @property {string} url
 * @property {string} origin
 */

/** @param {string} text */
function encodeNonAscii(text) {
  if (LONE_SURROGATE.test(text)) throw new UrlError("invalid unicode in URL");
  let out = "";
  for (const ch of text) {
    if ((ch.codePointAt(0) ?? 0) < 128) {
      out += ch;
    } else {
      for (const b of ENCODER.encode(ch)) out += "%" + b.toString(16).toUpperCase().padStart(2, "0");
    }
  }
  return out;
}

/**
 * @param {string} raw
 * @returns {{host: string, isIp: boolean}}
 */
export function normalizeHost(raw) {
  let host = raw.toLowerCase();
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (!host) throw new UrlError("empty host");
  if (host.startsWith("[")) throw new UrlError("IPv6 literals are not supported");
  // eslint-disable-next-line no-control-regex
  if (/[^\x00-\x7f]/.test(host)) {
    const ascii = domainToASCII(host);
    if (!ascii) throw new UrlError(`invalid internationalized host: ${raw}`);
    host = ascii;
  }
  if (!HOST_RE.test(host)) throw new UrlError(`invalid host: ${raw}`);
  const last = host.slice(host.lastIndexOf(".") + 1);
  if (NUMERIC_LABEL_RE.test(last)) {
    if (IPV4_RE.test(host)) return { host, isIp: true };
    throw new UrlError(`ambiguous numeric host: ${raw}`);
  }
  return { host, isIp: false };
}

/** @param {string} rawPath */
export function normalizePath(rawPath) {
  if (!rawPath) return "/";
  if (!rawPath.startsWith("/")) throw new UrlError("path must start with '/'");
  const path = encodeNonAscii(rawPath);
  let out = "";
  for (let i = 0; i < path.length; ) {
    const ch = path[i];
    if (ch !== "%") {
      out += ch;
      i += 1;
      continue;
    }
    const hex = path.slice(i + 1, i + 3);
    if (!HEX2_RE.test(hex)) throw new UrlError("invalid percent-encoding in path");
    const decoded = String.fromCharCode(parseInt(hex, 16));
    if (decoded === "/" || decoded === "\\" || decoded === "\0") {
      throw new UrlError("ambiguous encoded separator or NUL in path");
    }
    out += UNRESERVED_RE.test(decoded) ? decoded : "%" + hex.toUpperCase();
    i += 3;
  }
  const parts = out.split("/");
  /** @type {string[]} */
  const stack = [];
  const lastIndex = parts.length - 2;
  parts.slice(1).forEach((seg, idx) => {
    const isLast = idx === lastIndex;
    if (seg === ".") {
      if (isLast) stack.push("");
    } else if (seg === "..") {
      stack.pop();
      if (isLast) stack.push("");
    } else {
      stack.push(seg);
    }
  });
  return "/" + stack.join("/");
}

/**
 * @param {string} raw
 * @returns {NormalizedUrl}
 */
export function normalizeUrl(raw) {
  if (typeof raw !== "string") throw new UrlError("URL must be a string");
  if (!raw) throw new UrlError("empty URL");
  if (BAD_CHARS.test(raw)) {
    throw new UrlError("URL contains whitespace, control characters, or backslash");
  }
  const m = URL_RE.exec(raw);
  if (!m) throw new UrlError("not an absolute URL with scheme://");
  const scheme = m[1].toLowerCase();
  const authority = m[2];
  if (!(scheme in DEFAULT_PORTS)) throw new UrlError(`unsupported scheme: ${scheme}`);
  if (authority.includes("@")) throw new UrlError("userinfo in URL is not allowed");
  if (authority.startsWith("[")) throw new UrlError("IPv6 literals are not supported");
  let hostRaw = authority;
  let port = DEFAULT_PORTS[scheme];
  const colon = authority.lastIndexOf(":");
  if (colon !== -1) {
    hostRaw = authority.slice(0, colon);
    const portRaw = authority.slice(colon + 1);
    if (!/^[0-9]{1,5}$/.test(portRaw)) throw new UrlError("invalid port");
    port = parseInt(portRaw, 10);
    if (port < 1 || port > 65535) throw new UrlError("port out of range");
  }
  const { host, isIp } = normalizeHost(hostRaw);
  const path = normalizePath(m[3]);
  const query = encodeNonAscii((m[4] ?? "").slice(1));
  const origin = `${scheme}://${host}${port === DEFAULT_PORTS[scheme] ? "" : ":" + port}`;
  const url = `${origin}${path}${query ? "?" + query : ""}`;
  return { scheme, host, port, path, query, isIp, url, origin };
}

/**
 * Resolve a redirect Location against `base`. Absolute and scheme-relative locations are
 * handed to normalizeUrl untouched (WHATWG URL would silently "fix" odd hosts such as 127.1).
 * @param {string} base
 * @param {string} location
 */
export function resolveLocation(base, location) {
  if (!location) throw new UrlError("empty redirect location");
  if (BAD_CHARS.test(location)) {
    throw new UrlError("redirect location contains whitespace, control characters, or backslash");
  }
  if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(location)) return location;
  try {
    if (location.startsWith("//")) return `${new URL(base).protocol}${location}`;
    return new URL(location, base).href;
  } catch (err) {
    throw new UrlError(`cannot resolve redirect location: ${/** @type {Error} */ (err).message}`);
  }
}
