"""Configurable model routing. Never substitutes a model silently."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .errors import ConfigError, ModelError, ModelUnavailableError

_FRONTMATTER_MODEL = re.compile(r"^(model:\s*)(\S+)\s*$", re.MULTILINE)


@dataclass(frozen=True)
class Tier:
    name: str
    alias: str
    model_id: str


@dataclass(frozen=True)
class Assignment:
    task: str
    tier: str
    alias: str
    model_id: str


@dataclass(frozen=True)
class PipelineStage:
    stage: str
    assignment: Assignment
    output: str
    when: str


@dataclass(frozen=True)
class ModelConfig:
    tiers: Mapping[str, Tier]
    routing: Mapping[str, str]
    agents: Mapping[str, str]
    pipeline: tuple[Mapping[str, str], ...]
    light_max_parallel: int

    def resolve(self, task: str) -> Assignment:
        tier_name = self.routing.get(task)
        if tier_name is None:
            raise ModelError(f"unknown task type {task!r}; add it to config/models.yaml routing")
        return self._assignment(task, tier_name)

    def _assignment(self, task: str, tier_name: str) -> Assignment:
        t = self.tiers[tier_name]
        return Assignment(task, tier_name, t.alias, t.model_id)

    def resolve_pipeline(self) -> list[PipelineStage]:
        return [
            PipelineStage(
                s["stage"], self.resolve(s["task"]), s.get("output", ""), s.get("when", "")
            )
            for s in self.pipeline
        ]

    def agent_alias(self, agent: str) -> str:
        if agent not in self.agents:
            raise ModelError(f"agent {agent!r} not in config/models.yaml agents")
        return self.tiers[self.agents[agent]].alias


def ensure_available(assignment: Assignment, available: Iterable[str] | None) -> Assignment:
    """Raise if the assigned model is known to be unavailable. ``None`` = cannot verify.

    Deliberately no fallback: the caller must report the limitation to the user.
    """
    if available is None:
        return assignment
    have = {a.strip().lower() for a in available}
    if assignment.model_id.lower() in have or assignment.alias.lower() in have:
        return assignment
    raise ModelUnavailableError(
        f"model {assignment.model_id!r} (tier {assignment.tier!r}, task {assignment.task!r}) is "
        "not available in this environment; not substituting another model. "
        "Change config/models.yaml or make the model available."
    )


def parse_models(raw: object) -> ModelConfig:
    if not isinstance(raw, Mapping):
        raise ConfigError("models config must be a mapping")
    cfg: Mapping[str, Any] = raw
    if cfg.get("schema_version") != 1:
        raise ConfigError("models schema_version must be 1")
    tiers_raw = cfg.get("tiers")
    if not isinstance(tiers_raw, Mapping) or not tiers_raw:
        raise ConfigError("models.tiers must be a non-empty mapping")
    tiers: dict[str, Tier] = {}
    for name, t in tiers_raw.items():
        if not isinstance(t, Mapping) or not t.get("alias") or not t.get("model_id"):
            raise ConfigError(f"tier {name!r} needs 'alias' and 'model_id'")
        tiers[str(name)] = Tier(str(name), str(t["alias"]), str(t["model_id"]))
    routing = _tier_map(cfg.get("routing"), tiers, "routing")
    agents = _tier_map(cfg.get("agents"), tiers, "agents")
    pipeline = cfg.get("pipeline") or []
    for stage in pipeline:
        if not isinstance(stage, Mapping) or stage.get("task") not in routing:
            raise ConfigError(f"pipeline stage references unknown task: {stage!r}")
    par = cfg.get("parallel") or {}
    n = par.get("light_max_parallel", 1)
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise ConfigError("parallel.light_max_parallel must be an integer >= 1")
    return ModelConfig(tiers, routing, agents, tuple(dict(s) for s in pipeline), n)


def _tier_map(raw: object, tiers: Mapping[str, Tier], label: str) -> dict[str, str]:
    if not isinstance(raw, Mapping) or not raw:
        raise ConfigError(f"models.{label} must be a non-empty mapping")
    out: dict[str, str] = {}
    for key, tier in raw.items():
        if tier not in tiers:
            raise ConfigError(f"models.{label}.{key} references unknown tier {tier!r}")
        out[str(key)] = str(tier)
    return out


def load_models(path: str | Path = "config/models.yaml") -> ModelConfig:
    p = Path(path)
    try:
        return parse_models(yaml.safe_load(p.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot load model config {p}: {exc}") from exc


def sync_agents(
    config: ModelConfig, agents_dir: str | Path, *, check_only: bool = False
) -> list[str]:
    """Make ``model:`` in each agent file match the config; returns files that differ."""
    changed: list[str] = []
    for agent in config.agents:
        path = Path(agents_dir) / f"{agent}.md"
        if not path.is_file():
            raise ConfigError(f"agent file missing: {path}")
        text = path.read_text(encoding="utf-8")
        match = _FRONTMATTER_MODEL.search(text)
        if not match:
            raise ConfigError(f"{path} has no 'model:' line in its frontmatter")
        alias = config.agent_alias(agent)
        if match.group(2) != alias:
            changed.append(str(path))
            if not check_only:
                path.write_text(
                    _FRONTMATTER_MODEL.sub(rf"\g<1>{alias}", text, count=1), encoding="utf-8"
                )
    return changed
