"""Program configuration loader. Fails closed: unconfigured templates never load."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .errors import ConfigError
from .scope import ScopeGuard, parse_scope

PLATFORMS = ("hackerone", "intigriti", "yeswehack")
HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
FORBIDDEN_HEADERS = frozenset({"host", "content-length", "connection", "transfer-encoding"})
_PLACEHOLDER_RE = re.compile(r"REPLACE_ME|\bTODO\b|<[^<>\s][^<>]*>")
_TOP_KEYS = {"schema_version", "program", "scope", "testing"}
_PROGRAM_KEYS = {"platform", "handle", "name", "policy_url", "status", "policy_reviewed"}
_TESTING_KEYS = {
    "rate_limit_rps",
    "max_concurrency",
    "timeout_seconds",
    "max_redirects",
    "max_response_bytes",
    "max_requests",
    "allowed_methods",
    "user_agent",
    "required_headers",
}


@dataclass(frozen=True)
class TestingLimits:
    __test__ = False  # not a pytest class

    rate_limit_rps: float
    max_concurrency: int
    timeout_seconds: float
    max_redirects: int
    max_response_bytes: int
    allowed_methods: frozenset[str]
    user_agent: str
    required_headers: Mapping[str, str] = field(default_factory=dict)
    max_requests: int | None = None


@dataclass(frozen=True)
class ProgramConfig:
    platform: str
    handle: str
    name: str
    policy_url: str
    scope: ScopeGuard
    testing: TestingLimits
    source: Path | None = None

    @property
    def key(self) -> str:
        return f"{self.platform}/{self.handle}"


def find_placeholders(value: object, path: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, str):
        if _PLACEHOLDER_RE.search(value):
            found.append(path or "<root>")
    elif isinstance(value, Mapping):
        for k, v in value.items():
            found += find_placeholders(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, Sequence):
        for i, v in enumerate(value):
            found += find_placeholders(v, f"{path}[{i}]")
    return found


def _num(testing: Mapping[str, Any], key: str, *, integer: bool, minimum: float) -> Any:
    if key not in testing:
        raise ConfigError(f"testing.{key} is required")
    v = testing[key]
    ok_type = int if integer else (int, float)
    if isinstance(v, bool) or not isinstance(v, ok_type):
        raise ConfigError(f"testing.{key} must be a {'integer' if integer else 'number'}")
    if v < minimum:
        raise ConfigError(f"testing.{key} must be >= {minimum}")
    return v


def _check_header(name: object, value: object, label: str) -> None:
    if not isinstance(name, str) or not isinstance(value, str) or not name:
        raise ConfigError(f"{label}: header names and values must be strings")
    if re.search(r"[\r\n]", name + value) or not re.fullmatch(r"[A-Za-z0-9\-]+", name):
        raise ConfigError(f"{label}: invalid header {name!r}")
    if name.lower() in FORBIDDEN_HEADERS:
        raise ConfigError(f"{label}: header {name!r} may not be set")


def parse_testing(raw: object) -> TestingLimits:
    if not isinstance(raw, Mapping):
        raise ConfigError("'testing' must be a mapping")
    unknown = set(raw) - _TESTING_KEYS
    if unknown:
        raise ConfigError(f"unknown testing keys: {sorted(unknown)}")
    rps = float(_num(raw, "rate_limit_rps", integer=False, minimum=0.001))
    conc = int(_num(raw, "max_concurrency", integer=True, minimum=1))
    timeout = float(_num(raw, "timeout_seconds", integer=False, minimum=0.1))
    redirects = int(_num(raw, "max_redirects", integer=True, minimum=0))
    max_bytes = int(_num(raw, "max_response_bytes", integer=True, minimum=1))
    max_requests: int | None = None
    if raw.get("max_requests") is not None:
        max_requests = int(_num(raw, "max_requests", integer=True, minimum=1))
    methods_raw = raw.get("allowed_methods")
    if not isinstance(methods_raw, Sequence) or isinstance(methods_raw, str) or not methods_raw:
        raise ConfigError("testing.allowed_methods must be a non-empty list")
    methods = frozenset(str(m).upper() for m in methods_raw)
    if not methods <= HTTP_METHODS:
        raise ConfigError(f"testing.allowed_methods has unsupported entries: {sorted(methods)}")
    ua = raw.get("user_agent")
    if not isinstance(ua, str) or not ua.strip() or re.search(r"[\r\n]", ua):
        raise ConfigError("testing.user_agent must be a non-empty single-line string")
    headers_raw = raw.get("required_headers") or {}
    if not isinstance(headers_raw, Mapping):
        raise ConfigError("testing.required_headers must be a mapping")
    for k, v in headers_raw.items():
        _check_header(k, v, "testing.required_headers")
    return TestingLimits(
        rps, conc, timeout, redirects, max_bytes, methods, ua, dict(headers_raw), max_requests
    )


def parse_program(raw: object, source: Path | None = None) -> ProgramConfig:
    if not isinstance(raw, Mapping):
        raise ConfigError("program config must be a mapping")
    unknown = set(raw) - _TOP_KEYS
    if unknown:
        raise ConfigError(f"unknown top-level keys: {sorted(unknown)}")
    if raw.get("schema_version") != 1:
        raise ConfigError("schema_version must be 1")
    placeholders = find_placeholders(raw)
    if placeholders:
        raise ConfigError(f"unresolved placeholders (fill in from program policy): {placeholders}")
    prog = raw.get("program")
    if not isinstance(prog, Mapping):
        raise ConfigError("'program' must be a mapping")
    unknown = set(prog) - _PROGRAM_KEYS
    if unknown:
        raise ConfigError(f"unknown program keys: {sorted(unknown)}")
    if prog.get("status") != "active":
        raise ConfigError("program.status must be 'active' (templates are 'unconfigured')")
    if prog.get("policy_reviewed") is not True:
        raise ConfigError("program.policy_reviewed must be true after you read the policy")
    platform = prog.get("platform")
    if platform not in PLATFORMS:
        raise ConfigError(f"program.platform must be one of {PLATFORMS}")
    for key in ("handle", "name", "policy_url"):
        if not isinstance(prog.get(key), str) or not prog[key].strip():
            raise ConfigError(f"program.{key} is required")
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+", prog["handle"]):
        raise ConfigError("program.handle may only contain letters, digits, '_', '.', '-'")
    return ProgramConfig(
        platform=platform,
        handle=prog["handle"],
        name=prog["name"],
        policy_url=prog["policy_url"],
        scope=parse_scope(raw.get("scope")),
        testing=parse_testing(raw.get("testing")),
        source=source,
    )


def load_program(path: str | Path) -> ProgramConfig:
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"program config not found: {p}")
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (yaml.YAMLError, OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read program config {p}: {exc}") from exc
    return parse_program(raw, p)
