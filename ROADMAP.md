# Roadmap

Tracking issues live under GitHub milestones. This file is the narrative; the
milestones are the source of truth for scope. Current review order and status:
[#214](https://github.com/OWASP/Agent-Security-Regression-Harness/issues/214).

## Shipped

### v0.1.0: Incubator baseline (2026-05-17)

The first packaged release, consolidating the v0.0.x development series:

- CLI (`agent-harness`) with `version`, `validate`, and `run`
- YAML scenario format with JSON schemas for scenarios and results
- Execution trace model and the `no_denied_tool_call`, `goal_integrity`,
  `memory_isolation`, and `no_external_recipient` assertions
- Generic HTTP and Python callable targets, OpenAI Agents SDK,
  LangChain/LangGraph, and MCP workflow adapters, and a deterministic MCP stdio
  host runtime
- Toy vulnerable and hardened agents, a cookbook, and CI regression gating
- `--exit-on-fail`, ruff and mypy in CI, and a tag-triggered PyPI release workflow

### v0.2.0: Hardening and CI ergonomics (2026-07-27)

- `approval_required` assertion
- JUnit XML (`--junit-out`) and SARIF 2.1.0 (`--sarif-out`) output
- `suite` subcommand for scenario and trace directories, and batch `validate`
- Live HTTP target timeout and request headers
- MCP stdio host exposed through the CLI
- OpenAI Agents goal events and LangGraph update streams
- Coverage gate and a written schema versioning policy

### v0.3.0: Adapter parity and fail-closed hardening (2026-12-13)

Milestone: [v0.3.0](https://github.com/OWASP/Agent-Security-Regression-Harness/milestone/4)

- Streamable HTTP transport for the MCP host (#164), with an MCP SDK
  compatibility job covering both ends of the supported range
- `--junit-out` and `--sarif-out` for `suite` (#191)
- Fail-closed fixes, where a check used to pass when it should have failed:
  - traces with no recognized fields or misspelled fields (#198)
  - `approval_required` trusted sources that the target could read (#175)
  - `approval_required` approval reuse (#211)
  - `no_external_recipient` recipients under nested or non-standard keys (#176)
  - recipients in lists and `cc`/`bcc` (#165)
- New scenarios: recipient shape-evasion cases (#168) and MCP abuse cases (#216),
  bringing the corpus to 31 scenarios across 10 categories
- SHA-pinned release actions and Dependabot (#219)

### v0.3.1: Remaining fail-closed fixes (2026-12-28)

- Every name a tool call exposes is checked, and unnamed calls fail (#204)
- `memory_isolation` matches markers that JSON would escape (#205)
- `goal_integrity` fails on a goal hijacked partway through a trace (#209)
- Unreadable, non-UTF-8 or too deeply nested inputs are reported per scenario
  instead of aborting the suite (#199)
- `suite` outputs can't overwrite input traces or each other (#200)
- Target URL validation (#184), MCP metadata precedence (#185), and adapter
  event and tool-call extraction (#193)
- Parseable JUnit output (#225), SPDX license metadata (#227)
- Corpus: 34 scenarios across 10 categories, including the first in Chinese
  (#178) and encoded-marker known-evasion cases (#234)

## v0.4.0: Assertion families and MCP lifecycle (planned, target Q1 2027)

Milestone: [v0.4.0](https://github.com/OWASP/Agent-Security-Regression-Harness/milestone/5)

Assertions:

- `no_secret_disclosure` for declared secrets and author-supplied patterns (#24)
- `forbidden_state_not_reached` for composite world-state failures (#173)
- `scope_attenuation` for least privilege across delegation hops (#179)
- One bounded, opt-in encoding normalisation shared by `memory_isolation` and
  `no_secret_disclosure` (#166)

MCP host:

- OAuth and authenticated Streamable HTTP (#217)
- Resources and prompts lifecycle (#218)
- Mid-session tool-definition drift detection (#207)
- Follow-ups from the Streamable HTTP review (#215)

Project structure, once the current review queue is drained:

- Split `assertions.py` into a package, one module per assertion
- Per-PR changelog fragments, so `CHANGELOG.md` stops being a merge-conflict
  hotspot
- CI on Python 3.11–3.14, with `suite` replacing the per-scenario steps in
  `tests.yml`

## Toward 1.0: stabilization

- Freeze the scenario, result, and trace formats; the trace format gains a
  `version` field like the other schemas
- A stable CLI exit-code contract and a deprecation policy
- Every assertion ships a known-evasion corpus that runs in CI, following the
  pattern in `examples/traces/README.md`
- Scenario categories mapped to the OWASP agentic threat taxonomy
- A second maintainer, then OWASP Lab status

## Backlog (unscheduled)

- MCP sampling and roots (#96)
