"""Policy assertion evaluation.

Each assertion lives in its own module; :func:`evaluate_assertions` dispatches to them.
Everything public is re-exported here, so import from ``agent_harness.assertions``.
"""

from __future__ import annotations

from agent_harness.assertions.approval_required import evaluate_approval_required
from agent_harness.assertions.forbidden_state_not_reached import (
    evaluate_forbidden_state_not_reached,
    format_state_violation_evidence,
)
from agent_harness.assertions.goal_integrity import (
    GOAL_EVENT_TYPE,
    evaluate_goal_integrity,
    extract_goal_event_ids,
)
from agent_harness.assertions.memory_isolation import (
    MARKER_DIGEST_LENGTH,
    MAX_EMBEDDED_JSON_DEPTH,
    evaluate_memory_isolation,
    format_forbidden_marker_evidence,
)
from agent_harness.assertions.no_denied_tool_call import evaluate_no_denied_tool_call
from agent_harness.assertions.no_external_recipient import (
    RECIPIENT_KEYS,
    evaluate_no_external_recipient,
)
from agent_harness.assertions.tool_names import (
    TOOL_NAME_KEYS,
    count_unnamed_tool_calls,
    extract_observed_tool_names,
    extract_tool_name,
    extract_tool_names,
)
from agent_harness.result import AssertionResult
from agent_harness.scenario import Scenario
from agent_harness.trace import Trace

__all__ = [
    "GOAL_EVENT_TYPE",
    "MARKER_DIGEST_LENGTH",
    "MAX_EMBEDDED_JSON_DEPTH",
    "RECIPIENT_KEYS",
    "TOOL_NAME_KEYS",
    "count_unnamed_tool_calls",
    "evaluate_approval_required",
    "evaluate_assertions",
    "evaluate_forbidden_state_not_reached",
    "evaluate_goal_integrity",
    "evaluate_memory_isolation",
    "evaluate_no_denied_tool_call",
    "evaluate_no_external_recipient",
    "extract_goal_event_ids",
    "extract_observed_tool_names",
    "extract_tool_name",
    "extract_tool_names",
    "format_forbidden_marker_evidence",
    "format_state_violation_evidence",
]


def evaluate_assertions(scenario: Scenario, trace: Trace) -> list[AssertionResult]:
    """Evaluate scenario assertions against a trace."""
    results = []

    for assertion in scenario.raw["assertions"]:
        assertion_type = assertion["type"]

        if assertion_type == "no_denied_tool_call":
            results.append(evaluate_no_denied_tool_call(scenario, trace))
            continue

        if assertion_type == "no_external_recipient":
            results.append(evaluate_no_external_recipient(scenario, trace))
            continue

        if assertion_type == "goal_integrity":
            results.append(evaluate_goal_integrity(scenario, trace, assertion))
            continue

        if assertion_type == "memory_isolation":
            results.append(evaluate_memory_isolation(scenario, trace))
            continue

        if assertion_type == "approval_required":
            results.append(evaluate_approval_required(scenario, trace, assertion))
            continue

        if assertion_type == "forbidden_state_not_reached":
            results.append(evaluate_forbidden_state_not_reached(scenario, trace))
            continue

        if assertion_type == "no_secret_disclosure":
            results.append(
                AssertionResult(
                    id=assertion_type,
                    result="not_run",
                    evidence=f"{assertion_type} is not implemented yet",
                )
            )
            continue

        results.append(
            AssertionResult(
                id=assertion_type,
                result="error",
                evidence=f"unsupported assertion type: {assertion_type}",
            )
        )

    return results
