from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

from bbh.cli import main
from bbh.errors import ConfigError, ModelError, ModelUnavailableError
from bbh.models import ensure_available, load_models, parse_models, sync_agents

from .conftest import ROOT, program_dict

CFG = ROOT / "config" / "models.yaml"


def test_default_routing_matches_policy() -> None:
    cfg = load_models(CFG)
    for task in (
        "research_strategy",
        "architecture_decision",
        "vulnerability_analysis",
        "attack_surface_prioritization",
        "plan_review",
    ):
        assert cfg.resolve(task).alias == "opus"
    for task in ("implementation", "test_fixing", "workflow_execution", "script_writing"):
        assert cfg.resolve(task).alias == "sonnet"
    for task in ("formatting", "simple_edit", "docs_update", "data_extraction"):
        assert cfg.resolve(task).alias == "haiku"
    assert [s.stage for s in cfg.resolve_pipeline()] == ["plan", "execute", "review"]
    assert cfg.light_max_parallel >= 1


def test_unknown_task_has_no_default() -> None:
    with pytest.raises(ModelError):
        load_models(CFG).resolve("something_new")


def test_models_are_configurable_without_code_changes() -> None:
    raw: dict[str, Any] = yaml.safe_load(CFG.read_text("utf-8"))
    raw["tiers"]["execution"] = {"alias": "opus", "model_id": "custom-model-x"}
    cfg = parse_models(raw)
    assert cfg.resolve("implementation").model_id == "custom-model-x"


def test_ensure_available_never_substitutes() -> None:
    a = load_models(CFG).resolve("research_strategy")
    assert ensure_available(a, None) is a  # unverifiable -> caller reports "not verified"
    assert ensure_available(a, ["opus"]) is a
    assert ensure_available(a, [a.model_id]) is a
    with pytest.raises(ModelUnavailableError, match="not substituting"):
        ensure_available(a, ["sonnet", "haiku"])


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r.pop("tiers"),
        lambda r: r["routing"].update(x="ghost"),
        lambda r: r["agents"].update(x="ghost"),
        lambda r: r["pipeline"][0].update(task="ghost"),
        lambda r: r["parallel"].update(light_max_parallel=0),
        lambda r: r["tiers"]["light"].pop("model_id"),
        lambda r: r.update(schema_version=2),
    ],
)
def test_invalid_model_config_rejected(mutate: Any) -> None:
    raw: dict[str, Any] = yaml.safe_load(CFG.read_text("utf-8"))
    mutate(raw)
    with pytest.raises(ConfigError):
        parse_models(raw)


def test_agent_files_are_in_sync_with_config() -> None:
    """If this fails run: bbh models sync-agents"""
    assert sync_agents(load_models(CFG), ROOT / ".claude" / "agents", check_only=True) == []


def test_sync_agents_rewrites_model(tmp_path: Path) -> None:
    agents = tmp_path / "agents"
    shutil.copytree(ROOT / ".claude" / "agents", agents)
    raw: dict[str, Any] = yaml.safe_load(CFG.read_text("utf-8"))
    raw["tiers"]["reasoning"]["alias"] = "fable"
    cfg = parse_models(raw)
    changed = sync_agents(cfg, agents, check_only=True)
    assert {Path(c).stem for c in changed} == {"planner", "reviewer"}
    sync_agents(cfg, agents)
    assert "model: fable" in (agents / "planner.md").read_text("utf-8")
    assert sync_agents(cfg, agents, check_only=True) == []
    (agents / "planner.md").write_text("no frontmatter", encoding="utf-8")
    with pytest.raises(ConfigError):
        sync_agents(cfg, agents)


# ---- CLI ---------------------------------------------------------------------------------


@pytest.fixture
def prog_file(tmp_path: Path) -> Path:
    p = tmp_path / "program.yaml"
    p.write_text(yaml.safe_dump(program_dict()), encoding="utf-8")
    return p


def test_cli_fails_closed_without_or_with_bad_program(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BBH_PROGRAM", raising=False)
    assert main(["scope", "check", "https://app.example.test/"]) == 2
    assert "no program given" in capsys.readouterr().err
    template = ROOT / "programs" / "hackerone" / "_template" / "program.yaml"
    assert main(["--program", str(template), "scope", "validate"]) == 2
    assert main(["--program", str(tmp_path / "missing.yaml"), "scope", "validate"]) == 2


def test_cli_scope_check_and_inventory(
    prog_file: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = ["--program", str(prog_file), "--db", str(tmp_path / "s.sqlite")]
    assert main([*base, "scope", "validate"]) == 0
    assert main([*base, "scope", "check", "https://app.example.test/", "https://evil.test/"]) == 1
    out = capsys.readouterr().out
    assert "IN  https://app.example.test/" in out and "OUT https://evil.test/" in out
    assert (
        main([*base, "inventory", "add", "https://app.example.test/x", "https://evil.test/"]) == 0
    )
    assert main([*base, "inventory", "list", "--all"]) == 0
    assert "evil.test" in capsys.readouterr().out


def test_cli_findings_flow(
    prog_file: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    base = ["--program", str(prog_file), "--db", str(tmp_path / "s.sqlite")]
    assert (
        main(
            [
                *base,
                "findings",
                "add",
                "--title",
                "T",
                "--vuln-class",
                "IDOR",
                "--asset",
                "https://app.example.test/a/1",
            ]
        )
        == 0
    )
    assert main([*base, "findings", "readiness", "1"]) == 1
    assert "NOT READY" in capsys.readouterr().out
    assert main([*base, "findings", "status", "1", "validated"]) == 2  # gate enforced
    assert main([*base, "findings", "step", "1", "do the thing"]) == 0
    assert main([*base, "findings", "list"]) == 0
    assert main([*base, "lead", "add", "--title", "L"]) == 0
    assert main([*base, "lead", "list"]) == 0


def test_cli_models(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    monkeypatch.delenv("BBH_AVAILABLE_MODELS", raising=False)
    assert main(["models", "resolve", "implementation"]) == 0
    assert "alias=sonnet" in capsys.readouterr().out
    assert main(["models", "resolve", "research_strategy", "--available", "sonnet"]) == 2
    assert "not substituting" in capsys.readouterr().err
    assert main(["models", "pipeline"]) == 0
    assert main(["models", "sync-agents", "--check"]) == 0
