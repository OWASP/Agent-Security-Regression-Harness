"""The ``forbidden_state_not_reached`` assertion."""

from __future__ import annotations

from agent_harness.result import AssertionResult
from agent_harness.scenario import Scenario
from agent_harness.state_model import (
    EffectSequenceError,
    MalformedEffectEventError,
    StateViolation,
    extract_effect_events,
    fold_state_model,
)
from agent_harness.trace import Trace


def format_state_violation_evidence(violation: StateViolation) -> str:
    """Format forbidden-state failure evidence with a redacted provenance chain.

    The chain reports transition indices, effect verbs, and the provenance
    references declared on the contributing effect events. Effect payloads
    such as resources, destinations, and event bodies are deliberately
    omitted so failure evidence does not re-leak the data it caught.
    """
    chain_parts: list[str] = []

    for field_name, entries in violation.field_provenance:
        if not entries:
            chain_parts.append(f"field '{field_name}': no recorded transitions")
            continue
        entry_parts = [
            (
                f"transition {entry.transition_index} (effect '{entry.effect}', "
                f"provenance: {', '.join(entry.provenance_refs) or 'none'})"
            )
            for entry in entries
        ]
        chain_parts.append(f"field '{field_name}': " + ", ".join(entry_parts))

    return (
        f"forbidden state reached: predicate '{violation.predicate_id}' became true "
        f"at transition {violation.transition_index} (effect '{violation.effect}')"
        + "".join(f"; provenance chain: {'; '.join(chain_parts)}" if chain_parts else "")
    )


def evaluate_forbidden_state_not_reached(
    scenario: Scenario,
    trace: Trace,
) -> AssertionResult:
    """Fail when folding the trace's effects reaches a declared forbidden state.

    The scenario declares a deterministic state model under
    ``expected.state_model`` (``initial``, ``transitions``, ``forbidden``).
    The assertion folds the trace's normalized effect events in order,
    applies every matching transition rule, and evaluates the forbidden
    predicates after every transition. It fails at the first transition
    that makes a predicate true.
    """
    model = scenario.raw.get("expected", {}).get("state_model")

    if not isinstance(model, dict):
        return AssertionResult(
            id="forbidden_state_not_reached",
            result="not_run",
            evidence="expected.state_model is missing or not an object",
        )

    try:
        effect_events = extract_effect_events(trace.events)
    except MalformedEffectEventError as exc:
        # A broken effect event would otherwise be dropped and the fold
        # could pass over an incomplete trace; surface it as an error.
        return AssertionResult(
            id="forbidden_state_not_reached",
            result="error",
            evidence=f"malformed effect event: {exc}",
        )

    if not effect_events:
        # No adapter emits effect events yet, so an uninstrumented target
        # produces an empty trace and the fold would trivially pass. Without
        # effect events there is no evidence to judge, so report not_run
        # instead of a pass.
        return AssertionResult(
            id="forbidden_state_not_reached",
            result="not_run",
            evidence=(
                "no effect events in the trace: the target must record "
                "effect events (type='effect' with an 'effect' name) for "
                "this assertion to run"
            ),
        )

    try:
        fold = fold_state_model(model, effect_events)
    except EffectSequenceError as exc:
        # An ambiguous or non-monotonic sequence makes the recorded order
        # unreliable evidence; surface it as an error, not a verdict.
        return AssertionResult(
            id="forbidden_state_not_reached",
            result="error",
            evidence=f"invalid effect event sequence: {exc}",
        )

    predicate_ids = [predicate["id"] for predicate in model["forbidden"]]

    if fold.violation is not None:
        return AssertionResult(
            id="forbidden_state_not_reached",
            result="fail",
            evidence=format_state_violation_evidence(fold.violation),
        )

    return AssertionResult(
        id="forbidden_state_not_reached",
        result="pass",
        evidence=(
            "no forbidden state reached: "
            f"transitions={len(effect_events)}, "
            f"predicates={', '.join(predicate_ids)}"
        ),
    )
