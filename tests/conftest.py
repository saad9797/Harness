from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from bbh.program import ProgramConfig, parse_program
from bbh.state import StateDB

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).parent.parent


def conformance() -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / "scope_conformance.json").read_text("utf-8"))
    return data


def program_dict() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "program": {
            "platform": "hackerone",
            "handle": "testprog",
            "name": "Test Program",
            "policy_url": "https://example.test/policy",
            "status": "active",
            "policy_reviewed": True,
        },
        "scope": copy.deepcopy(conformance()["scope"]),
        "testing": {
            "rate_limit_rps": 1000,
            "max_concurrency": 2,
            "timeout_seconds": 5,
            "max_redirects": 3,
            "max_response_bytes": 1000,
            "allowed_methods": ["GET", "HEAD", "OPTIONS"],
            "user_agent": "bbh-test/1.0",
            "required_headers": {"X-Test-Header": "from-policy"},
        },
    }


@pytest.fixture
def program() -> ProgramConfig:
    return parse_program(program_dict())


@pytest.fixture
def db() -> StateDB:
    return StateDB(":memory:")
