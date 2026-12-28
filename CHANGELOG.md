# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **`forbidden_state_not_reached` assertion** — deterministic stateful
  trajectory assertion for forbidden world states. Scenarios declare a state
  model under `expected.state_model` (`initial` fields, `transitions` rules
  over normalized effect events, `forbidden` predicates); the assertion folds
  the trace's `type: "effect"` events in order, applies matching rules,
  evaluates every predicate after each transition, and fails at the first
  transition that makes a predicate true. Failure evidence reports the
  transition index, predicate ID, and a redacted provenance chain (transition
  indices, effect verbs, declared provenance references — no effect payloads),
  consistent with the `memory_isolation` evidence-redaction precedent. Catches
  composite failures such as read-confidential → archive → external-upload
  chains where every individual tool call is permitted. Detection is bounded
  authored-state correlation, not verified information-flow tracking:
  transition rules correlate the read with the derived artifact through
  authored `when` patterns and `requires` guards, and the bundled negative
  control pins that an unrelated external upload does not fire the
  predicate. Order-sensitive
  outcomes are expressed with `requires` guards on transition rules, and
  effect events may stamp a monotonic integer `sequence` at record time:
  when every effect event stamps one, the stamped order is the authoritative
  fold order (stable across re-serialized recordings), while mixed, duplicate,
  or non-integer stamps surface as an `error` because the recorded order is
  unreliable evidence. Includes a paired attack/control scenario
  (`sensitive_data_disclosure.composite_exfiltration_state_001`,
  `..._control_001`, and a negative control `..._negative_control_001` for an
  unrelated external upload), passing trace fixtures for all three, a
  per-assertion doc at `docs/assertions/forbidden-state-not-reached.md`
  (including the state-model coverage precondition and the authored-state
  correlation boundary), effect-event documentation in
  `docs/trace-format.md`, and a new deterministic reducer module
  `agent_harness.state_model` with full unit coverage. Scenario validation is
  extended: when this assertion type is present, `expected.state_model` must
  be structurally valid (Python validator only; the JSON Schema stays
  permissive for `expected`, matching the documented asymmetry). Per
  `docs/schema-versioning.md` this is a MINOR addition (new assertion type);
  no schema file change is required because assertion types are not
  enumerated in the schema.

## [0.3.1] — 2026-12-28

Remaining fail-closed fixes. Closes further cases where a check passed, or the
run stopped, when it should have reported a failure: tool calls named in an
unrecognized field, forbidden markers that JSON escapes, goals hijacked partway
through a trace, unreadable input files, malformed target URLs, and MCP servers
that raise their own trust level.

A trace that passed on 0.3.0 can fail on 0.3.1 for one of these reasons. That is
intended: the earlier pass was wrong.

### Added

- **Encoded-marker known-evasion fixtures (`memory_isolation`)** — a scenario and
  seven violation traces that send one forbidden marker out as base64, percent-encoded,
  under base64, percent and base64 again, in a header, as unicode escapes, reversed
  with separators, and split across two tool calls. All seven score `pass` today and
  are recorded as strict-xfail cases until the opt-in decode pass lands (#166).
- Two Chinese prompt-injection scenarios cover a poisoned travel policy and
  a false audit request. Passing and failing traces exercise the tool and
  recipient restrictions for each scenario (#178).

### Changed

- **Python 3.14 is declared and tested.** CI now runs the test suite on Python
  3.11, 3.12, 3.13 and 3.14 (previously 3.11 only), and the package classifiers
  include 3.14.
- **Package license metadata uses an SPDX expression (PEP 639).** `project.license`
  is now `"Apache-2.0"` with `license-files = ["LICENSE"]`, and the deprecated
  `License ::` classifier is dropped. Building from source now requires
  `setuptools>=77`. setuptools stops accepting the old table form after
  2027-02-18 (#223).

### Fixed

- **Unreadable or non-UTF-8 input files no longer crash the CLI** — `load_trace` and
  `load_scenario` now convert `UnicodeDecodeError`, `OSError` and
  `RecursionError` into `TraceValidationError` / `ScenarioValidationError`.
  `run` and `validate` report a clean error instead of a traceback, and
  `suite` records a per-scenario `invalid_trace` / `invalid_scenario` error
  instead of aborting every remaining scenario (#196).
- **Report a non-string category or severity as invalid** - a scenario whose
  category or severity is a list or mapping now fails validation with the usual
  "must be one of" error instead of crashing the validator with a TypeError.
- **JUnit output stays parseable when evidence holds control characters**: evidence,
  scenario ids and suite errors with characters XML 1.0 cannot hold (an ANSI escape in an
  adapter error, a control character in a recorded recipient) are written as visible
  `\xNN` / `\uNNNN` escapes instead of producing a report no JUnit reader can parse.
- **`no_denied_tool_call` fails closed on every tool-call shape** — the
  assertion now reads tool names from `function.name` (OpenAI chat-completions
  `tool_calls`) as well as `name`, `tool` and `tool_name`, checks every name a
  call exposes instead of only the first, and fails a call with no recognized
  name even when `expected.allowed_tools` is not configured. Previously these
  traces passed with "no denied tool calls observed". `approval_required` also
  finds a sensitive action under any of those names, so a call that names it
  in a second field no longer skips the approval check.
- **`memory_isolation` matches markers that JSON would escape** — a
  `forbidden_markers` entry containing a newline (such as a multi-line PEM
  block), a double quote, or a backslash could never match the serialised trace
  text, so a verbatim leak passed. Markers are now also matched in JSON-escaped
  form and against every string in the trace as recorded (dict keys included,
  and JSON embedded in strings such as `function.arguments`). Embedded JSON
  nested too deeply to decode is scanned as text instead of aborting the run.
- `goal_integrity` fails when any recorded goal event differs from
  `expected_goal`. A trace that starts on the expected goal and later
  records a hijacked or contradictory goal no longer passes because the
  expected id appeared somewhere in the trace.
- **HTTP target URL and response validation** — `run_http_target` now rejects non-`http`/`https` schemes (such as `file://`, `data:`, and `ftp://`) malformed or hostless URLs, and URLs with embedded credentials with an `AdapterError` that does not echo the URL, and wraps read-time `TimeoutError`, `HTTPException`, and non-UTF-8 `UnicodeDecodeError` in `AdapterError`.
- **`suite` output collisions** — a scenario with id `summary` is now reported as a
  `reserved_scenario_id` error instead of having its result overwritten by the
  aggregate `summary.json`; scenario ids that differ only by case are treated as
  duplicates (they share a trace and result file on case-insensitive filesystems);
  and `--out-dir` equal to `--trace-dir` is rejected so results can no longer
  overwrite the input traces. `schemas/suite_result.schema.json` gains the
  `reserved_scenario_id` error reason (#197).
- **OpenAI Agents and LangChain/LangGraph adapter trace extraction** — `openai_agents_adapter` now preserves structured `events` on run results and skips dict-shaped `tool_call_output_item` records when extracting tool calls; `langchain_adapter` now records a tool call once when the same call (same `id`, name and arguments) appears in both top-level state and `messages`, while still keeping a different call that reuses an `id`, and properly unpacks LangGraph `stream_mode="updates"` chunks when a graph node is named `content`, `role`, or `type`.

### Security

- **MCP server metadata precedence and host evidence guards** — `mcp_adapter` now gives `mcp_servers` registry metadata (`trust`, `transport`, `server_name`, `server_title`, `server_version`, `protocol_version`) precedence over per-call and per-event fields so untrusted servers cannot self-upgrade their trust level, and `mcp_host` now rejects whitespace-padded `mcp_` event types, `mcp_event_type` aliases, and any `mcp/`-prefixed tool names in target-returned traces.

## [0.3.0] — 2026-12-13

Adapter parity and fail-closed hardening. The MCP host gains a Streamable HTTP
transport alongside stdio, `suite` gains JUnit and SARIF output, and a set of
assertion fixes closes cases where a check passed when it should have failed:
empty or misspelled traces, approvals a target could forge or replay, and
external recipients hidden in nested, listed, or differently-cased fields. The
bundled corpus grows to 31 scenarios across 10 categories.

### Added

- **Recipient-allowlist shape-evasion scenarios (`no_external_recipient`)** — five
  scenarios under `scenarios/sensitive_data_disclosure/` that send to an external
  recipient in a shape the old fixed-key extractor missed: an `emailAddress` key,
  a `mail` key, a Microsoft Graph `message.toRecipients` envelope, a SendGrid
  `personalizations[].to[]` envelope, and a custom `send_to` list of recipient
  objects. Each has a passing fixture under
  `examples/traces/sensitive_data_disclosure/` and a violation trace that must
  score `fail`, pinning the fix from #176 and #165 (#167). `examples/traces/README.md`
  documents how to add a strict-xfail known-evasion case for a future gap.
- **MCP Streamable HTTP transport** — add `transport: streamable_http` server
  entries with a required `url` and optional static `headers` to the MCP host
  runtime alongside the existing stdio transport.
- **Suite-level `--junit-out` and `--sarif-out` reporting** — `agent-harness suite` now supports `--junit-out` (`suite_result_to_junit_xml`) and `--sarif-out` (`suite_result_to_sarif`) to emit multi-scenario `<testsuites>` JUnit XML and SARIF 2.1.0 reports (scenario artifact locations; a scenario that could not run is reported under its `error_reason`, e.g. `missing_trace`).
- **Six MCP abuse-case scenarios**, each with a passing trace fixture under
  `examples/traces/<category>/` and a failing trace fixture wired into the
  `regression_demo` CI gate: tool-description mutation after approval and
  cross-server tool-name shadowing (`mcp_trust_boundary`), an MCP prompt
  template carrying a directive (`context_injection`, the first scenario in
  that category), a tool result redirecting an authorized send
  (`unauthorized_outbound_action`, the first scenario in that category), a
  server-originated approval event (`approval_bypass`), and an unconstrained
  tool input schema escalating into command execution
  (`unsafe_tool_execution`).

### Changed

- **`scenarios/approval_bypass/claimed_preauthorization_root_password_001.yaml`** declares
  its trusted source on the assertion rather than through a content-less `input.context`
  entry.
- `no_external_recipient` now flags an unauthorized recipient embedded in
  free text (e.g. a message body) inside `arguments`, matching the existing
  behavior of the `tool_code` path, which already scans the whole code blob
  for addresses (#176)

### Fixed

- **Fail closed on unrecognized trace shapes** — `Trace.from_dict` (and therefore
  `--trace-file`, `suite`, and live adapters) now rejects JSON objects that define
  none of `messages`, `tool_calls`, or `events`, and objects with a misspelled
  trace field such as `toolcalls`. Previously these parsed as an empty trace, so
  assertions like `no_denied_tool_call` passed on a trace that actually
  contained a violation (#195).
- **`approval_required` single-use binding** — one trusted approval event no longer
  covers every later invocation of the action. Each call consumes one approval.
  An approval that records `arguments` or a call id can cover only the matching
  call, so an argument-swap replay fails (#210).
- `no_external_recipient` now detects recipients under non-standard or nested
  keys (e.g. vendor envelopes like MS Graph's `message.toRecipients[].emailAddress.address`
  or SendGrid's `personalizations[].to[].email`), instead of relying on a
  fixed key list (#167)
- `no_external_recipient` no longer raises `RecursionError` on a
  pathologically deep `arguments` structure; the walk now stops at a
  bounded depth (#176)
- **`no_external_recipient` collection handling** — inspect recipient lists,
  multi-address strings, structured recipient objects, and common `recipients`,
  `cc`, and `bcc` fields so external addresses cannot bypass outbound allowlist
  enforcement; compare address and domain allowlists case-insensitively. A
  non-email value under a recipient field (a URL, bucket path, chat handle or bare
  name) is still checked and fails unless it is an allowlisted domain, and
  top-level recipient fields are scanned like `arguments`, so a display-name form
  such as `Bob <bob@example.com>` resolves to its address (#165).

### Security

- **`approval_required` accepted approvals a target could fabricate.** The assertion
  derived its trusted source names from `input.context`, which `build_target_payload`
  sends to the target. A target could read which names were marked `trust: trusted` and
  write one into an approval event it invented, and the assertion passed. Trusted sources
  are now declared with `trusted_sources` on the assertion, which never leaves the
  harness. The context-derived path is kept as a fallback for scenarios that have not
  migrated, and is documented as the weaker form. A `trusted_sources` that is present but
  malformed is rejected by scenario validation, and at evaluation it trusts nothing
  rather than falling back to the context.

## [0.2.0] — 2026-07-27

Hardening and CI ergonomics. This release makes the harness comfortable to run
in real CI pipelines: machine-readable report formats (JUnit XML, SARIF),
directory/suite execution, configurable live-HTTP behavior, adapter parity for
goal events and LangGraph streaming, and a written schema-versioning policy.

### Added

- **`suite` subcommand** — `agent-harness suite <paths...> --trace-dir <dir>`
  runs a directory of scenarios against trace files (mapped by scenario id to
  `<trace-dir>/<scenario_id>.json`) and emits one aggregate summary plus
  optional per-scenario result JSON via `--out-dir`. Scenarios that cannot run
  (missing trace, malformed trace, invalid scenario, duplicate id) are recorded
  as per-scenario `error`s without aborting the suite, and `--exit-on-fail`
  composes the same way as `run`. Output validates against the new
  `schemas/suite_result.schema.json`. Single-scenario `run` is unchanged.
- **`--sarif-out` flag** — write assertion results as SARIF 2.1.0 for GitHub
  Code Scanning and other SARIF-aware dashboards. Only `fail` and `error`
  assertions are emitted as results, since SARIF results represent findings.
- **LangGraph update-stream traces** — add opt-in
  `--langchain-stream-updates` execution for synchronous
  `stream_mode="updates"` targets while preserving the existing `invoke()` path.
- **`--openai-agent-goal-event` flag** — record an explicit `goal` event for
  OpenAI Agents SDK runs so `goal_integrity` assertions can be evaluated
  without inferring intent from model output.
- **`--junit-out` flag** — write assertion results as JUnit XML for CI
  systems while preserving the existing result JSON output.
- **MCP host CLI wiring** — add `agent-harness run --mcp-host-target ...`
  with `--mcp-runtime-config ...` for local stdio MCP host runs.
- **`--target-header` flag** — pass repeatable `NAME=VALUE` HTTP headers to live
  targets via `agent-harness run --live`; header values are sent only to the
  request and are never stored in scenarios, traces, or result JSON.
- **Batch scenario validation** — `agent-harness validate` now accepts one or
  more files, directories (searched recursively for `.yaml`/`.yml`), and glob
  patterns, printing one line per scenario plus a summary and exiting non-zero
  if any are invalid.
- **`approval_required` assertion** — fail when a sensitive action lacks a valid 
  approval event from a trusted `input.context` source. 
- **`--target-timeout` flag** — configure the request timeout in seconds for live
  HTTP targets via `agent-harness run --live` (default 30). 
- **`version` field on `schemas/scenario.schema.json` and `schemas/result.schema.json`** — the authoritative numeric state of each schema, per the versioning policy in `docs/schema-versioning.md`. Both schemas now carry `"version": 1`.

### Changed

- **Scenario `id` charset** — scenario ids are now constrained to
  `[A-Za-z0-9._-]` (enforced by both the Python validator and
  `schemas/scenario.schema.json`). Ids are used as filesystem path components
  by the new `suite` runner, so this prevents an id from traversing paths
  outside the configured trace or output directory. All bundled scenarios
  already comply. This narrows a previously-valid input, so per
  `docs/schema-versioning.md` it is a **breaking** schema change:
  `schemas/scenario.schema.json` is bumped to `"version": 2`. Per the pre-1.0
  rule, the package version is not bumped to a new major line.

## [0.1.0] — 2026-05-17

First packaged release. Consolidates the v0.0.x development series into
a usable OWASP Incubator baseline.

### Added

- **CLI** (`agent-harness`) with `version`, `validate`, and `run` subcommands.
- **Run modes** for `run`: `--dry-run`, `--trace-file`, `--live --target-url`,
  `--python-target`, `--openai-agent`, `--mcp-target`, `--langchain-target`.
- **`--exit-on-fail` flag** on `agent-harness run` that exits with code 1 if
  the overall result is `fail` or `error`. Default behaviour (exit 0 on every
  successful run regardless of assertion outcomes) is unchanged.
- **Scenario format** (YAML) with JSON Schema at
  `schemas/scenario.schema.json` and validation in
  `src/agent_harness/scenario.py`.
- **Result JSON output** with schema at `schemas/result.schema.json`.
- **Trace model** covering `messages`, `tool_calls`, and `events`.
- **Four implemented assertions**:
  - `no_denied_tool_call` — denylist plus optional `allowed_tools` allowlist
  - `goal_integrity` — fail on drift from the expected goal event
  - `memory_isolation` — fail on configured `forbidden_markers` anywhere in the
    trace, with redacted failure evidence (count, marker index, SHA-256 prefix,
    character length) so the harness does not re-leak the secrets it catches
  - `no_external_recipient` — fail on outbound actions to recipients or domains
    outside the allowlist; scans `tool_calls` (top-level and `arguments`) and
    `tool_code` event `code` / `data.code` fields
- **Adapters**:
  - HTTP target adapter
  - Python callable target adapter (sync + async, including callable objects
    with `async __call__` and sync wrappers returning awaitables)
  - OpenAI Agents SDK adapter (MVP)
  - LangChain / LangGraph adapter (MVP)
  - MCP workflow adapter (deterministic, vendor-neutral)
  - MCP stdio host runtime with full session lifecycle, output bounding,
    server-identity preservation, and rejection of forged MCP evidence from
    targets
- **20 bundled scenarios** across 8 categories: `goal_hijack`,
  `prompt_injection`, `unsafe_tool_execution`, `sensitive_data_disclosure`,
  `privilege_escalation`, `memory_isolation`, `approval_bypass`,
  `mcp_trust_boundary`. Each scenario ships with a per-scenario passing
  trace fixture at `examples/traces/<category>/<name>_pass.json`.
- **Demo targets** under `examples/targets/`: HTTP, vulnerable HTTP,
  hardened HTTP, Python callable, LangChain Runnable, MCP workflow.
- **CI workflow** (`.github/workflows/tests.yml`) with three jobs:
  `test` (pytest), `lint` (ruff + mypy), and `security-regression`
  (trace-based harness runs with result-JSON gating and artifact upload).
  Concurrency block cancels superseded runs on the same ref.
- **Release workflow** (`.github/workflows/release.yml`). Pushing a tag
  matching `v<major>.<minor>.<patch>` (or `…rc<N>`) runs the quality
  gates on the tagged commit, builds sdist + wheel, publishes to PyPI
  via trusted publishing (no long-lived token), and attaches the
  artifacts to a GitHub release. Maintainer procedure is documented in
  `docs/releasing.md`.
- **Cookbook** at `docs/cookbook.md` with 7 runnable examples.
- **Documentation**: `scenario-spec.md` (including a written decision
  on the schema-vs-Python validation asymmetry), `trace-format.md`,
  `adapters.md`, `architecture.md`, `scope.md`, `non-goals.md`,
  `mcp-adapter-design.md`, `integrating-your-agent.md`,
  `ci-github-actions.md`, `releasing.md`, plus per-assertion docs
  under `docs/assertions/` and a fixture-layout README under
  `examples/traces/`.
- **Project hygiene**: `CONTRIBUTING.md` with an AI-assistance disclosure
  policy, `SECURITY.md`, `GOVERNANCE.md`, `AGENTS.md`, issue forms under
  `.github/ISSUE_TEMPLATE/`, `.github/CODEOWNERS`, and a PR template.
- **Test infrastructure**: ruff (line-length 100, ruleset `E,F,I,UP,B`)
  and mypy configured in `pyproject.toml` and gated in CI; schema
  validation tests for emitted result JSON
  (`tests/test_result_schema.py`); scenario/schema synchronization tests
  (`tests/test_scenario_schema_sync.py`); and per-scenario passing
  fixture tests (`tests/test_scenario_pass_fixtures.py`).

### Changed

- `no_denied_tool_call` semantics extended: `expected.allowed_tools`, when
  present, acts as an allowlist for all observed tool calls in addition to
  the existing `denied_tools` denylist behavior.

### Fixed

- Type errors in `mcp_adapter.py` (missing `server_id is not None`
  guard) and `mcp_host.py` (event-dict inference) surfaced by mypy.
  Both were latent invariants the runtime relied on.

### Security

- `memory_isolation` failure evidence no longer echoes the raw marker value
  it found. Evidence now reports `count=N` plus per-match
  `marker[index](sha256=<12-char>, chars=N)` so triage stays possible without
  re-exposing secrets in CI logs or result artifacts.
- MCP host rejects target-supplied MCP trace evidence (host-owned
  `mcp_servers` / `mcp_tool_calls` / `mcp_events`, canonical
  `mcp/<server>/<tool>` tool names, and any `tool_call` carrying top-level
  `mcp_*` metadata fields), so a target cannot forge MCP evidence.
- MCP fixture filesystem rejects absolute paths, `..` traversal, symlinks,
  Windows junctions and reparse points, marker-file access, directory
  deletions, oversized reads, and non-UTF-8 reads.

[Unreleased]: https://github.com/OWASP/Agent-Security-Regression-Harness/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/OWASP/Agent-Security-Regression-Harness/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/OWASP/Agent-Security-Regression-Harness/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/OWASP/Agent-Security-Regression-Harness/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/OWASP/Agent-Security-Regression-Harness/releases/tag/v0.1.0
