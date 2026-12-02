"""Scope guard: decides whether a URL may be touched. Fails closed on any doubt.

Mirrored by ``js/src/scope.js``; both are checked against the shared conformance fixture.

Semantics:
* Rules match on normalized host (exact, or ``*.suffix`` which matches any depth of
  subdomain but NOT the apex), optional ``path_prefix`` (segment boundary, case-sensitive),
  optional ``schemes`` and ``ports`` (defaulting to the global scheme list and the scheme's
  default port).
* ``out_of_scope`` always wins over ``in_scope``.
* Anything that fails to parse is denied.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .errors import ConfigError, OutOfScopeError, UrlError
from .urlnorm import (
    DEFAULT_PORTS,
    NormalizedUrl,
    normalize_host,
    normalize_path,
    normalize_url,
    resolve_location,
)

_RULE_KEYS = {"host", "path_prefix", "schemes", "ports", "note"}
_SCOPE_KEYS = {"allowed_schemes", "in_scope", "out_of_scope"}


@dataclass(frozen=True)
class ScopeRule:
    host: str
    wildcard: bool
    path_prefix: str | None = None
    schemes: frozenset[str] | None = None
    ports: frozenset[int] | None = None

    def matches(self, url: NormalizedUrl, default_schemes: frozenset[str]) -> bool:
        if self.wildcard:
            if url.is_ip or not url.host.endswith("." + self.host):
                return False
        elif url.host != self.host:
            return False
        if url.scheme not in (self.schemes or default_schemes):
            return False
        if url.port not in (self.ports or frozenset({DEFAULT_PORTS[url.scheme]})):
            return False
        if self.path_prefix is not None:
            prefix = self.path_prefix.rstrip("/")
            if prefix and not (url.path == prefix or url.path.startswith(prefix + "/")):
                return False
        return True

    def describe(self) -> str:
        host = ("*." if self.wildcard else "") + self.host
        return host + (self.path_prefix or "")


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    url: str | None = None  # normalized URL when parsing succeeded
    rule: str | None = None


def parse_rule(raw: object) -> ScopeRule:
    if isinstance(raw, str):
        raw = {"host": raw}
    if not isinstance(raw, Mapping):
        raise ConfigError(f"scope rule must be a string or mapping, got {type(raw).__name__}")
    unknown = set(raw) - _RULE_KEYS
    if unknown:
        raise ConfigError(f"unknown scope rule keys: {sorted(unknown)}")
    host_raw = raw.get("host")
    if not isinstance(host_raw, str) or not host_raw:
        raise ConfigError("scope rule requires a non-empty 'host'")
    wildcard = host_raw.startswith("*.")
    bare = host_raw[2:] if wildcard else host_raw
    if "*" in bare:
        raise ConfigError(f"wildcard only allowed as leading '*.': {host_raw!r}")
    try:
        host, is_ip = normalize_host(bare)
    except UrlError as exc:
        raise ConfigError(f"invalid rule host {host_raw!r}: {exc}") from exc
    if wildcard and (is_ip or host.count(".") < 1):
        raise ConfigError(f"wildcard needs a domain with at least two labels: {host_raw!r}")
    path_prefix = raw.get("path_prefix")
    if path_prefix is not None:
        if not isinstance(path_prefix, str) or not path_prefix.startswith("/"):
            raise ConfigError("path_prefix must be a string starting with '/'")
        try:
            path_prefix = normalize_path(path_prefix)
        except UrlError as exc:
            raise ConfigError(f"invalid path_prefix: {exc}") from exc
    schemes = _parse_schemes(raw.get("schemes"), "rule schemes")
    ports = raw.get("ports")
    port_set: frozenset[int] | None = None
    if ports is not None:
        if not isinstance(ports, Sequence) or isinstance(ports, str) or not ports:
            raise ConfigError("ports must be a non-empty list")
        for p in ports:
            if isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535:
                raise ConfigError(f"invalid port: {p!r}")
        port_set = frozenset(int(p) for p in ports)
    return ScopeRule(host, wildcard, path_prefix, schemes, port_set)


def _parse_schemes(raw: object, label: str) -> frozenset[str] | None:
    if raw is None:
        return None
    if not isinstance(raw, Sequence) or isinstance(raw, str) or not raw:
        raise ConfigError(f"{label} must be a non-empty list")
    out = set()
    for s in raw:
        if not isinstance(s, str) or s.lower() not in DEFAULT_PORTS:
            raise ConfigError(f"{label}: unsupported scheme {s!r}")
        out.add(s.lower())
    return frozenset(out)


class ScopeGuard:
    def __init__(
        self,
        in_scope: Sequence[ScopeRule],
        out_of_scope: Sequence[ScopeRule] = (),
        allowed_schemes: frozenset[str] = frozenset({"https"}),
    ) -> None:
        if not in_scope:
            raise ConfigError("in_scope must contain at least one rule")
        if not allowed_schemes:
            raise ConfigError("allowed_schemes must not be empty")
        self.in_scope = tuple(in_scope)
        self.out_of_scope = tuple(out_of_scope)
        self.allowed_schemes = allowed_schemes

    def check(self, url: str) -> ScopeDecision:
        """Never raises; any parse problem is a denial."""
        try:
            n = normalize_url(url)
        except UrlError as exc:
            return ScopeDecision(False, f"unparseable URL: {exc}")
        for rule in self.out_of_scope:
            if rule.matches(n, self.allowed_schemes):
                return ScopeDecision(False, "matches out_of_scope rule", n.url, rule.describe())
        for rule in self.in_scope:
            if rule.matches(n, self.allowed_schemes):
                return ScopeDecision(True, "matches in_scope rule", n.url, rule.describe())
        return ScopeDecision(False, "no in_scope rule matches", n.url)

    def require(self, url: str) -> NormalizedUrl:
        decision = self.check(url)
        if not decision.allowed:
            raise OutOfScopeError(url, decision.reason)
        return normalize_url(url)

    def check_redirect(self, from_url: str, location: str) -> ScopeDecision:
        """Validate the target of a redirect as if it were a fresh request."""
        try:
            target = resolve_location(from_url, location)
        except UrlError as exc:
            return ScopeDecision(False, f"bad redirect location: {exc}")
        return self.check(target)


def parse_scope(raw: object) -> ScopeGuard:
    if not isinstance(raw, Mapping):
        raise ConfigError("'scope' must be a mapping")
    unknown = set(raw) - _SCOPE_KEYS
    if unknown:
        raise ConfigError(f"unknown scope keys: {sorted(unknown)}")
    cfg: Mapping[str, Any] = raw
    in_raw = cfg.get("in_scope")
    if not isinstance(in_raw, Sequence) or isinstance(in_raw, str) or not in_raw:
        raise ConfigError("scope.in_scope must be a non-empty list")
    out_raw = cfg.get("out_of_scope") or []
    if not isinstance(out_raw, Sequence) or isinstance(out_raw, str):
        raise ConfigError("scope.out_of_scope must be a list")
    schemes = _parse_schemes(cfg.get("allowed_schemes"), "scope.allowed_schemes")
    if schemes is None:
        raise ConfigError("scope.allowed_schemes is required (e.g. [https])")
    return ScopeGuard([parse_rule(r) for r in in_raw], [parse_rule(r) for r in out_raw], schemes)
