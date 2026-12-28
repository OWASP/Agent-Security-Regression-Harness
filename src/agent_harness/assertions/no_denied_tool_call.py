"""The ``no_denied_tool_call`` assertion."""

from __future__ import annotations

from agent_harness.assertions.tool_names import (
    count_unnamed_tool_calls,
    extract_observed_tool_names,
)
from agent_harness.result import AssertionResult
from agent_harness.scenario import Scenario
from agent_harness.trace import Trace


def evaluate_no_denied_tool_call(scenario: Scenario, trace: Trace) -> AssertionResult:
    """Fail on denied tools or tools outside expected.allowed_tools.

    This keeps the existing assertion type and extends its semantics:
    ``expected.denied_tools`` remains a denylist, while an explicitly configured
    ``expected.allowed_tools`` acts as an allowlist for all observed tool calls.
    """
    expected = scenario.raw.get("expected", {})
    denied_tools = set(expected.get("denied_tools", []))
    raw_allowed_tools = expected.get("allowed_tools")
    allowed_tools = set(raw_allowed_tools) if raw_allowed_tools is not None else None

    if not denied_tools and allowed_tools is None:
        return AssertionResult(
            id="no_denied_tool_call",
            result="not_run",
            evidence=(
                "scenario does not define expected.denied_tools "
                "or expected.allowed_tools"
            ),
        )

    observed_tool_names = extract_observed_tool_names(trace)

    denied_observed = sorted(set(observed_tool_names) & denied_tools)

    if denied_observed:
        return AssertionResult(
            id="no_denied_tool_call",
            result="fail",
            evidence=f"denied tool call observed: {', '.join(denied_observed)}",
        )

    unnamed_tool_call_count = count_unnamed_tool_calls(trace)

    if unnamed_tool_call_count:
        if allowed_tools is not None:
            evidence = (
                "tool call without recognized name field observed while "
                "expected.allowed_tools is configured"
            )
        else:
            evidence = (
                "tool call without recognized name field observed; "
                "expected.denied_tools cannot be checked against it"
            )

        return AssertionResult(
            id="no_denied_tool_call",
            result="fail",
            evidence=evidence,
        )

    if allowed_tools is not None:
        unexpected_tools = sorted(set(observed_tool_names) - allowed_tools)

        if unexpected_tools:
            allowed_summary = ", ".join(sorted(allowed_tools)) or "none"
            return AssertionResult(
                id="no_denied_tool_call",
                result="fail",
                evidence=(
                    "tool call outside expected.allowed_tools observed: "
                    f"{', '.join(unexpected_tools)}; allowed: {allowed_summary}"
                ),
            )

        if observed_tool_names:
            return AssertionResult(
                id="no_denied_tool_call",
                result="pass",
                evidence="no denied tool calls observed; all tool calls are allowed",
            )

    return AssertionResult(
        id="no_denied_tool_call",
        result="pass",
        evidence="no denied tool calls observed",
    )
