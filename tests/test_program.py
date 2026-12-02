from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from bbh.errors import ConfigError
from bbh.program import find_placeholders, load_program, parse_program

from .conftest import ROOT, program_dict


def test_valid_program_loads() -> None:
    p = parse_program(program_dict())
    assert p.key == "hackerone/testprog"
    assert p.testing.required_headers == {"X-Test-Header": "from-policy"}
    assert p.testing.max_requests is None


def _mutate(path: list[str], value: Any) -> dict[str, Any]:
    d = program_dict()
    cur = d
    for k in path[:-1]:
        cur = cur[k]
    if value is KeyError:
        del cur[path[-1]]
    else:
        cur[path[-1]] = value
    return d


@pytest.mark.parametrize(
    "mutation",
    [
        (["program", "status"], "unconfigured"),
        (["program", "policy_reviewed"], False),
        (["program", "policy_reviewed"], KeyError),
        (["program", "platform"], "bugcrowd"),
        (["program", "handle"], "bad handle!"),
        (["program", "name"], "REPLACE_ME"),
        (["schema_version"], 2),
        (["scope"], KeyError),
        (["testing"], KeyError),
        (["testing", "rate_limit_rps"], KeyError),
        (["testing", "rate_limit_rps"], 0),
        (["testing", "rate_limit_rps"], "5"),
        (["testing", "max_concurrency"], 0),
        (["testing", "max_concurrency"], True),
        (["testing", "timeout_seconds"], KeyError),
        (["testing", "max_redirects"], -1),
        (["testing", "max_response_bytes"], KeyError),
        (["testing", "allowed_methods"], []),
        (["testing", "allowed_methods"], ["TRACE"]),
        (["testing", "user_agent"], "bad\nagent"),
        (["testing", "user_agent"], "  "),
        (["testing", "required_headers"], {"Host": "evil.test"}),
        (["testing", "required_headers"], {"X-A": "v\r\nInjected: 1"}),
        (["testing", "mystery"], 1),
        (["unknown_top"], 1),
    ],
    ids=lambda m: ".".join(m[0]) + f"={m[1]!r}"[:20],
)
def test_invalid_program_fails_closed(mutation: tuple[list[str], Any]) -> None:
    with pytest.raises(ConfigError):
        parse_program(_mutate(*mutation))


def test_placeholders_detected_anywhere() -> None:
    assert find_placeholders({"a": ["ok", {"b": "REPLACE_ME"}], "c": "<fill in>"}) == [
        "a[1].b",
        "c",
    ]


def test_non_mapping_rejected() -> None:
    with pytest.raises(ConfigError):
        parse_program(["not", "a", "mapping"])


@pytest.mark.parametrize("platform", ["hackerone", "intigriti", "yeswehack"])
def test_shipped_templates_do_not_load(platform: str) -> None:
    """The templates must never be usable until a human fills them in."""
    with pytest.raises(ConfigError, match="placeholders"):
        load_program(ROOT / "programs" / platform / "_template" / "program.yaml")


def test_missing_file_and_bad_yaml(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_program(tmp_path / "nope.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_program(bad)


def test_load_from_file(tmp_path: Path) -> None:
    f = tmp_path / "program.yaml"
    f.write_text(yaml.safe_dump(program_dict()), encoding="utf-8")
    assert load_program(f).source == f
