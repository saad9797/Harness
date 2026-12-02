# Orchestration: plan -> execute -> review

Models are configured in `config/models.yaml` (tiers -> model ids/aliases, task types -> tiers).
Change them there, then run `bbh models sync-agents` to update `.claude/agents/*.md`.

| Tier | Default | Use for | Never for |
|---|---|---|---|
| reasoning | Opus | research strategy, attack-surface prioritization, vulnerability analysis, architecture decisions, planning hard investigations, reviewing complex/unresolved results | routine implementation |
| execution | Sonnet | implementing an approved plan: scripts, utilities, running workflows, fixing test failures | deciding strategy or judging exploitability/severity |
| light | Haiku | formatting, simple edits, docs updates, basic data extraction, straightforward code changes | anything needing project-wide context or judgment |

## Pattern
1. **Plan (`planner`, reasoning).** Output: objective, prioritized hypotheses tied to state (`bbh lead list`, `bbh inventory list --unique`), ordered steps naming exact commands, **acceptance criteria**, stop conditions. Use `templates/investigation-plan.md`.
2. **Execute (`implementer`, execution).** Follows the plan literally; reports result per acceptance criterion; escalates (does not guess) when a criterion needs judgment.
3. **Review (`reviewer`, reasoning)** - only for complex results or unresolved issues. Verdict per criterion; report / keep investigating / drop.
4. **Parallel light work.** `light-worker` (up to `parallel.light_max_parallel`) for independent, bounded subtasks that carry all their context in the prompt (e.g. reformat 5 files, extract hostnames from 5 logs).

## Checks
- `bbh models resolve <task>` shows which model a task type maps to; `bbh models pipeline` shows the whole chain.
- Pass `--available a,b` (or set `BBH_AVAILABLE_MODELS`) to verify the assignment against what the environment offers.
  If the assigned model is unavailable the command **fails with an error**; it never falls back to another tier.
  Report that limitation to the user and let them change the config.
- Unknown task types are errors; add them to `routing` deliberately.
- `bbh models sync-agents --check` fails when agent files drift from the config (also run by the test suite).

## Limits of this harness
Claude Code selects the model per subagent from the frontmatter that `sync-agents` writes; the Python code
resolves and validates routing but does not itself call any model API.
