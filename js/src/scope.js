// Scope guard. Mirror of src/bbh/scope.py + the scope-relevant part of src/bbh/program.py.
// Fails closed: any configuration problem throws ConfigError; check() never throws.
import { readFileSync } from "node:fs";
import YAML from "yaml";
import { DEFAULT_PORTS, UrlError, normalizeHost, normalizePath, normalizeUrl, resolveLocation } from "./urlnorm.js";

export class ConfigError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = "ConfigError";
  }
}

export class OutOfScopeError extends Error {
  /**
   * @param {string} url
   * @param {string} reason
   */
  constructor(url, reason) {
    super(`out of scope: ${JSON.stringify(url)} (${reason})`);
    this.name = "OutOfScopeError";
  }
}

/**
 * @typedef {object} ScopeRule
 * @property {string} host
 * @property {boolean} wildcard
 * @property {string|null} pathPrefix
 * @property {Set<string>|null} schemes
 * @property {Set<number>|null} ports
 *
 * @typedef {object} ScopeDecision
 * @property {boolean} allowed
 * @property {string} reason
 * @property {string|null} url
 * @property {string|null} rule
 */

const RULE_KEYS = new Set(["host", "path_prefix", "schemes", "ports", "note"]);
const SCOPE_KEYS = new Set(["allowed_schemes", "in_scope", "out_of_scope"]);
const PROGRAM_KEYS = new Set(["platform", "handle", "name", "policy_url", "status", "policy_reviewed"]);
const PLATFORMS = ["hackerone", "intigriti", "yeswehack"];
const PLACEHOLDER_RE = /REPLACE_ME|\bTODO\b|<[^<>\s][^<>]*>/;

/** @param {unknown} v @returns {v is Record<string, unknown>} */
const isMap = (v) => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * @param {unknown} raw
 * @param {string} label
 * @returns {Set<string>|null}
 */
function parseSchemes(raw, label) {
  if (raw === undefined || raw === null) return null;
  if (!Array.isArray(raw) || raw.length === 0) throw new ConfigError(`${label} must be a non-empty list`);
  const out = new Set();
  for (const s of raw) {
    if (typeof s !== "string" || !(s.toLowerCase() in DEFAULT_PORTS)) {
      throw new ConfigError(`${label}: unsupported scheme ${JSON.stringify(s)}`);
    }
    out.add(s.toLowerCase());
  }
  return out;
}

/**
 * @param {unknown} rawRule
 * @returns {ScopeRule}
 */
export function parseRule(rawRule) {
  const raw = typeof rawRule === "string" ? { host: rawRule } : rawRule;
  if (!isMap(raw)) throw new ConfigError("scope rule must be a string or mapping");
  const unknown = Object.keys(raw).filter((k) => !RULE_KEYS.has(k));
  if (unknown.length) throw new ConfigError(`unknown scope rule keys: ${unknown.sort().join(", ")}`);
  const hostRaw = raw.host;
  if (typeof hostRaw !== "string" || !hostRaw) throw new ConfigError("scope rule requires a non-empty 'host'");
  const wildcard = hostRaw.startsWith("*.");
  const bare = wildcard ? hostRaw.slice(2) : hostRaw;
  if (bare.includes("*")) throw new ConfigError(`wildcard only allowed as leading '*.': ${hostRaw}`);
  let host;
  let isIp;
  try {
    ({ host, isIp } = normalizeHost(bare));
  } catch (err) {
    throw new ConfigError(`invalid rule host ${hostRaw}: ${/** @type {Error} */ (err).message}`);
  }
  if (wildcard && (isIp || !host.includes("."))) {
    throw new ConfigError(`wildcard needs a domain with at least two labels: ${hostRaw}`);
  }
  let pathPrefix = null;
  if (raw.path_prefix !== undefined && raw.path_prefix !== null) {
    if (typeof raw.path_prefix !== "string" || !raw.path_prefix.startsWith("/")) {
      throw new ConfigError("path_prefix must be a string starting with '/'");
    }
    try {
      pathPrefix = normalizePath(raw.path_prefix);
    } catch (err) {
      throw new ConfigError(`invalid path_prefix: ${/** @type {Error} */ (err).message}`);
    }
  }
  const schemes = parseSchemes(raw.schemes, "rule schemes");
  let ports = null;
  if (raw.ports !== undefined && raw.ports !== null) {
    if (!Array.isArray(raw.ports) || raw.ports.length === 0) throw new ConfigError("ports must be a non-empty list");
    for (const p of raw.ports) {
      if (!Number.isInteger(p) || p < 1 || p > 65535) throw new ConfigError(`invalid port: ${p}`);
    }
    ports = new Set(/** @type {number[]} */ (raw.ports));
  }
  return { host, wildcard, pathPrefix, schemes, ports };
}

/**
 * @param {ScopeRule} rule
 * @param {import("./urlnorm.js").NormalizedUrl} url
 * @param {Set<string>} defaultSchemes
 */
function ruleMatches(rule, url, defaultSchemes) {
  if (rule.wildcard) {
    if (url.isIp || !url.host.endsWith("." + rule.host)) return false;
  } else if (url.host !== rule.host) {
    return false;
  }
  if (!(rule.schemes ?? defaultSchemes).has(url.scheme)) return false;
  if (!(rule.ports ?? new Set([DEFAULT_PORTS[url.scheme]])).has(url.port)) return false;
  if (rule.pathPrefix !== null) {
    const prefix = rule.pathPrefix.replace(/\/+$/, "");
    if (prefix && !(url.path === prefix || url.path.startsWith(prefix + "/"))) return false;
  }
  return true;
}

/** @param {ScopeRule} rule */
const describe = (rule) => (rule.wildcard ? "*." : "") + rule.host + (rule.pathPrefix ?? "");

export class ScopeGuard {
  /**
   * @param {ScopeRule[]} inScope
   * @param {ScopeRule[]} outOfScope
   * @param {Set<string>} allowedSchemes
   */
  constructor(inScope, outOfScope = [], allowedSchemes = new Set(["https"])) {
    if (!inScope.length) throw new ConfigError("in_scope must contain at least one rule");
    if (!allowedSchemes.size) throw new ConfigError("allowed_schemes must not be empty");
    this.inScope = inScope;
    this.outOfScope = outOfScope;
    this.allowedSchemes = allowedSchemes;
  }

  /**
   * Never throws; any parse problem is a denial.
   * @param {string} url
   * @returns {ScopeDecision}
   */
  check(url) {
    let n;
    try {
      n = normalizeUrl(url);
    } catch (err) {
      if (!(err instanceof UrlError)) throw err;
      return { allowed: false, reason: `unparseable URL: ${err.message}`, url: null, rule: null };
    }
    for (const rule of this.outOfScope) {
      if (ruleMatches(rule, n, this.allowedSchemes)) {
        return { allowed: false, reason: "matches out_of_scope rule", url: n.url, rule: describe(rule) };
      }
    }
    for (const rule of this.inScope) {
      if (ruleMatches(rule, n, this.allowedSchemes)) {
        return { allowed: true, reason: "matches in_scope rule", url: n.url, rule: describe(rule) };
      }
    }
    return { allowed: false, reason: "no in_scope rule matches", url: n.url, rule: null };
  }

  /** @param {string} url */
  require(url) {
    const d = this.check(url);
    if (!d.allowed) throw new OutOfScopeError(url, d.reason);
    return normalizeUrl(url);
  }

  /**
   * @param {string} fromUrl
   * @param {string} location
   * @returns {ScopeDecision}
   */
  checkRedirect(fromUrl, location) {
    let target;
    try {
      target = resolveLocation(fromUrl, location);
    } catch (err) {
      if (!(err instanceof UrlError)) throw err;
      return { allowed: false, reason: `bad redirect location: ${err.message}`, url: null, rule: null };
    }
    return this.check(target);
  }
}

/** @param {unknown} raw */
export function parseScope(raw) {
  if (!isMap(raw)) throw new ConfigError("'scope' must be a mapping");
  const unknown = Object.keys(raw).filter((k) => !SCOPE_KEYS.has(k));
  if (unknown.length) throw new ConfigError(`unknown scope keys: ${unknown.sort().join(", ")}`);
  const inRaw = raw.in_scope;
  if (!Array.isArray(inRaw) || inRaw.length === 0) throw new ConfigError("scope.in_scope must be a non-empty list");
  const outRaw = raw.out_of_scope ?? [];
  if (!Array.isArray(outRaw)) throw new ConfigError("scope.out_of_scope must be a list");
  const schemes = parseSchemes(raw.allowed_schemes, "scope.allowed_schemes");
  if (schemes === null) throw new ConfigError("scope.allowed_schemes is required (e.g. [https])");
  return new ScopeGuard(inRaw.map(parseRule), outRaw.map(parseRule), schemes);
}

/**
 * @param {unknown} value
 * @param {string} path
 * @returns {string[]}
 */
export function findPlaceholders(value, path = "") {
  if (typeof value === "string") return PLACEHOLDER_RE.test(value) ? [path || "<root>"] : [];
  if (Array.isArray(value)) return value.flatMap((v, i) => findPlaceholders(v, `${path}[${i}]`));
  if (isMap(value)) return Object.entries(value).flatMap(([k, v]) => findPlaceholders(v, path ? `${path}.${k}` : k));
  return [];
}

/**
 * Validate the program-level gates (placeholders, status, policy_reviewed) and parse scope.
 * Testing limits are validated by the Python loader; Node tools here make no network requests.
 * @param {unknown} raw
 */
export function parseProgramScope(raw) {
  if (!isMap(raw)) throw new ConfigError("program config must be a mapping");
  if (raw.schema_version !== 1) throw new ConfigError("schema_version must be 1");
  const placeholders = findPlaceholders(raw);
  if (placeholders.length) {
    throw new ConfigError(`unresolved placeholders (fill in from program policy): ${placeholders.join(", ")}`);
  }
  const prog = raw.program;
  if (!isMap(prog)) throw new ConfigError("'program' must be a mapping");
  const unknown = Object.keys(prog).filter((k) => !PROGRAM_KEYS.has(k));
  if (unknown.length) throw new ConfigError(`unknown program keys: ${unknown.sort().join(", ")}`);
  if (prog.status !== "active") throw new ConfigError("program.status must be 'active'");
  if (prog.policy_reviewed !== true) throw new ConfigError("program.policy_reviewed must be true");
  if (typeof prog.platform !== "string" || !PLATFORMS.includes(prog.platform)) {
    throw new ConfigError(`program.platform must be one of ${PLATFORMS.join(", ")}`);
  }
  return { platform: prog.platform, handle: String(prog.handle), scope: parseScope(raw.scope) };
}

/** @param {string} path */
export function loadProgramScope(path) {
  let raw;
  try {
    raw = YAML.parse(readFileSync(path, "utf8"));
  } catch (err) {
    throw new ConfigError(`cannot read program config ${path}: ${/** @type {Error} */ (err).message}`);
  }
  return parseProgramScope(raw);
}
