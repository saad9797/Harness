from __future__ import annotations

from typing import Any

import pytest

from bbh.errors import ConfigError, OutOfScopeError, UrlError
from bbh.scope import ScopeGuard, parse_rule, parse_scope
from bbh.urlnorm import normalize_url, resolve_location

from .conftest import conformance

DATA = conformance()
GUARD = parse_scope(DATA["scope"])


@pytest.mark.parametrize("case", DATA["normalize"], ids=lambda c: c["input"][:40])
def test_normalize_conformance(case: dict[str, Any]) -> None:
    if case.get("error"):
        with pytest.raises(UrlError):
            normalize_url(case["input"])
    else:
        assert normalize_url(case["input"]).url == case["expected"]


@pytest.mark.parametrize("case", DATA["cases"], ids=lambda c: c["url"][:50])
def test_scope_conformance(case: dict[str, Any]) -> None:
    assert GUARD.check(case["url"]).allowed is case["allowed"]


@pytest.mark.parametrize("case", DATA["redirects"], ids=lambda c: c["location"][:40] or "empty")
def test_redirect_conformance(case: dict[str, Any]) -> None:
    assert GUARD.check_redirect(case["from"], case["location"]).allowed is case["allowed"]


def test_exclusion_wins_and_reports_rule() -> None:
    d = GUARD.check("https://admin.example.test/")
    assert not d.allowed and d.rule == "admin.example.test"


def test_require_raises_out_of_scope() -> None:
    with pytest.raises(OutOfScopeError):
        GUARD.require("https://evil.test/")
    assert GUARD.require("https://app.example.test/x").host == "app.example.test"


def test_check_never_raises_on_garbage() -> None:
    for junk in ["\x00", "https://" + "a" * 5000, "https://a/%", None]:
        assert GUARD.check(junk).allowed is False  # type: ignore[arg-type]


def test_resolve_location_rejects_control_chars() -> None:
    with pytest.raises(UrlError):
        resolve_location("https://a.test/", "/x\ny")


# ---- configuration validation (fail closed) ----------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"allowed_schemes": ["https"]},
        {"allowed_schemes": ["https"], "in_scope": []},
        {"in_scope": ["a.test"]},
        {"allowed_schemes": ["ftp"], "in_scope": ["a.test"]},
        {"allowed_schemes": ["https"], "in_scope": ["a.test"], "extra": 1},
        {"allowed_schemes": ["https"], "in_scope": ["*.com"]},
        {"allowed_schemes": ["https"], "in_scope": ["*"]},
        {"allowed_schemes": ["https"], "in_scope": ["a.*.test"]},
        {"allowed_schemes": ["https"], "in_scope": ["*.1.2.3.4"]},
        {"allowed_schemes": ["https"], "in_scope": [{"host": "a.test", "path_prefix": "x"}]},
        {"allowed_schemes": ["https"], "in_scope": [{"host": "a.test", "ports": [0]}]},
        {"allowed_schemes": ["https"], "in_scope": [{"host": "a.test", "bogus": 1}]},
        {"allowed_schemes": ["https"], "in_scope": [42]},
    ],
)
def test_invalid_scope_config_fails_closed(bad: Any) -> None:
    with pytest.raises(ConfigError):
        parse_scope(bad)


def test_scope_must_be_mapping() -> None:
    with pytest.raises(ConfigError):
        parse_scope(None)


def test_guard_requires_in_scope_rules() -> None:
    with pytest.raises(ConfigError):
        ScopeGuard([])


def test_rule_host_is_normalized() -> None:
    assert parse_rule("APP.Example.Test.").host == "app.example.test"
