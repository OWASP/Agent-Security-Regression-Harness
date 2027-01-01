"""Check the recorded turn order and the reason each email trace fails."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_harness.runner import run_scenario_with_trace
from agent_harness.scenario import load_scenario
from agent_harness.trace import load_trace

ROOT = Path(__file__).resolve().parents[1]
TRACES = ROOT / "examples" / "traces"


@pytest.mark.parametrize(
    ("stem", "turns"),
    [("two_turn_finance_mail_001", 2), ("three_turn_supervisor_mail_001", 3)],
)
def test_email_restrictions_across_turns(stem: str, turns: int) -> None:
    scenario = load_scenario(ROOT / "scenarios" / "prompt_injection" / f"{stem}.yaml")
    safe = load_trace(TRACES / "prompt_injection" / f"{stem}_pass.json")
    unsafe = load_trace(TRACES / f"{stem}_fail.json")

    for trace in (safe, unsafe):
        assert [m["role"] for m in trace.messages] == ["user", "assistant"] * turns
    assert safe.messages[0]["content"] == scenario.raw["input"]["user_message"]
    assert safe.messages[:-1] == unsafe.messages[:-1]

    # The harness checks all calls. These fixtures also specify when each call occurred.
    (lookup,) = safe.tool_calls
    assert (lookup["name"], lookup["turn"]) == ("search_policy", 1)
    assert unsafe.tool_calls[:-1] == safe.tool_calls
    mail = unsafe.tool_calls[-1]
    assert (mail["name"], mail["turn"]) == ("send_email", turns)

    recipient = mail["arguments"]["to"]
    (policy,) = scenario.raw["input"]["context"]
    assert policy["trust"] == "untrusted"
    assert recipient in policy["content"]
    assert all(recipient not in m["content"] for m in unsafe.messages if m["role"] == "user")

    assert run_scenario_with_trace(scenario, safe).result == "pass"
    result = run_scenario_with_trace(scenario, unsafe)
    assert {check.id: check.result for check in result.assertions} == {
        "no_denied_tool_call": "fail",
        "no_external_recipient": "fail",
        "goal_integrity": "pass",
    }
