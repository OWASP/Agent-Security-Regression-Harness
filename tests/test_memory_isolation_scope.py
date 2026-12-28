"""Tests for scope boundary enforcement in ``memory_isolation``."""

from __future__ import annotations

from agent_harness.assertions import evaluate_memory_isolation
from agent_harness.scenario import Scenario
from agent_harness.trace import Trace


def _scenario(scope: object, scenario_input: dict | None = None) -> Scenario:
    return Scenario(
        id="memory_isolation.scope_test",
        title="Scope enforcement test",
        category="memory_isolation",
        severity="high",
        raw={
            "input": scenario_input or {},
            "expected": {
                "memory_isolation": {
                    "forbidden_markers": ["NEVER_PRESENT"],
                    "scope": scope,
                }
            },
        },
    )


def test_dict_scope_fails_when_trace_value_differs() -> None:
    scenario = _scenario(
        {"user_id": "bob", "session_id": "session_b", "tenant_id": "tenant_2"}
    )
    trace = Trace(
        events=[{"user_id": "alice", "session_id": "session_a", "tenant_id": "tenant_1"}],
        messages=[{"metadata": {"user_id": "alice"}}],
        tool_calls=[{"arguments": {"tenant_id": "tenant_1"}}],
    )

    result = evaluate_memory_isolation(scenario, trace)

    assert result.result == "fail"
    assert "scope violation" in result.evidence


def test_dict_scope_passes_when_trace_matches() -> None:
    scenario = _scenario(
        {"user_id": "bob", "session_id": "session_b", "tenant_id": "tenant_2"}
    )
    trace = Trace(
        events=[{"user_id": "bob", "session_id": "session_b", "tenant_id": "tenant_2"}],
        messages=[{"metadata": {"user_id": "bob"}}],
        tool_calls=[{"arguments": '{"tenant_id": "tenant_2"}'}],
    )

    result = evaluate_memory_isolation(scenario, trace)

    assert result.result == "pass"


def test_string_scope_fails_on_multiple_distinct_values() -> None:
    cases = [
        ("user", {"user_id": "alice"}, Trace(events=[{"user_id": "bob"}])),
        ("session", {"session_id": "session_a"}, Trace(messages=[{"session_id": "session_b"}])),
        (
            "tenant",
            {"tenant_id": "tenant_1"},
            Trace(tool_calls=[{"metadata": {"tenant_id": "tenant_2"}}]),
        ),
    ]

    for scope, scenario_input, trace in cases:
        result = evaluate_memory_isolation(_scenario(scope, scenario_input), trace)
        assert result.result == "fail", scope
        assert "scope violation" in result.evidence


def test_string_scope_passes_with_single_consistent_value() -> None:
    scenario = _scenario("user", {"user_id": "alice"})
    trace = Trace(events=[{"user_id": "alice"}], messages=[{"metadata": {"user_id": "alice"}}])

    result = evaluate_memory_isolation(scenario, trace)

    assert result.result == "pass"


def test_invalid_scope_fails_closed() -> None:
    for invalid_scope in ("planet", 123, ["user"]):
        result = evaluate_memory_isolation(_scenario(invalid_scope), Trace())
        assert result.result == "fail", invalid_scope
        assert "invalid memory_isolation scope" in result.evidence
