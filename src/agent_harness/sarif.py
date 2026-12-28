"""SARIF 2.1.0 output for harness results."""

from __future__ import annotations

import json
from typing import Any

from agent_harness import __version__
from agent_harness.result import AssertionResult, HarnessResult, SuiteResult

_TOOL_NAME = "agent-harness"
_TOOL_VERSION = __version__
_TOOL_URI = "https://github.com/OWASP/Agent-Security-Regression-Harness"
_SCHEMA = "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json"

_SARIF_LEVEL: dict[str, str] = {
    "fail": "error",
    "error": "warning",
    "pass": "none",
    "not_run": "none",
}


class _RuleSet:
    """SARIF rules in first-seen order, de-duplicated by rule id."""

    def __init__(self) -> None:
        self.rules: list[dict[str, Any]] = []
        self._seen: set[str] = set()

    def add(self, rule_id: str, name: str, description: str) -> None:
        if rule_id in self._seen:
            return
        self._seen.add(rule_id)
        self.rules.append(
            {
                "id": rule_id,
                "name": name,
                "shortDescription": {"text": description},
                "helpUri": _TOOL_URI,
                "properties": {"tags": ["security", "regression"]},
            }
        )


def _assertion_result(
    rules: _RuleSet,
    scenario_id: str,
    assertion: AssertionResult,
    properties: dict[str, Any],
    locations: list[dict[str, Any]],
) -> dict[str, Any]:
    rule_id = f"agent-harness/{assertion.id}"
    rules.add(rule_id, assertion.id, f"Security assertion: {assertion.id}")

    message_text = f"Scenario '{scenario_id}' assertion '{assertion.id}' {assertion.result}"
    if assertion.evidence:
        message_text += f": {assertion.evidence}"

    return {
        "ruleId": rule_id,
        "level": _SARIF_LEVEL[assertion.result],
        "message": {"text": message_text},
        "properties": {
            "scenario_id": scenario_id,
            **properties,
            "assertion_id": assertion.id,
            "result": assertion.result,
            "evidence": assertion.evidence,
        },
        "locations": locations,
    }


def _document(
    rules: _RuleSet, results: list[dict[str, Any]], run_properties: dict[str, Any]
) -> str:
    sarif: dict[str, Any] = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": _TOOL_NAME,
                        "version": _TOOL_VERSION,
                        "informationUri": _TOOL_URI,
                        "rules": rules.rules,
                    }
                },
                "results": results,
                "properties": run_properties,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def result_to_sarif(result: HarnessResult) -> str:
    """Render a harness result as a SARIF 2.1.0 document.

    Only failed and errored assertions produce SARIF results. Passed and
    not-run assertions are omitted because SARIF results represent findings,
    not confirmations. Rule IDs are derived from assertion IDs and are stable
    across runs of the same scenario.
    """
    rules = _RuleSet()
    sarif_results = [
        _assertion_result(rules, result.scenario_id, assertion, {}, [])
        for assertion in result.assertions
        if assertion.result not in {"pass", "not_run"}
    ]
    return _document(
        rules,
        sarif_results,
        {
            "scenario_id": result.scenario_id,
            "mode": result.mode,
            "overall_result": result.result,
        },
    )


def suite_result_to_sarif(suite_result: SuiteResult) -> str:
    """Render an aggregate suite result as a SARIF 2.1.0 document.

    Scenarios that ran contribute their failed and errored assertions, located
    at the scenario file. Scenarios that could not run (missing or invalid
    trace, invalid scenario, duplicate id) are reported under a rule named for
    their ``error_reason``.
    """
    rules = _RuleSet()
    sarif_results: list[dict[str, Any]] = []

    for entry in suite_result.entries:
        locations = (
            [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": entry.scenario_path.replace("\\", "/")}
                    }
                }
            ]
            if entry.scenario_path
            else []
        )

        if entry.detail is not None and entry.error_reason is None:
            sarif_results.extend(
                _assertion_result(
                    rules,
                    entry.detail.scenario_id,
                    assertion,
                    {"scenario_path": entry.scenario_path},
                    locations,
                )
                for assertion in entry.detail.assertions
                if assertion.result not in {"pass", "not_run"}
            )
            continue

        if entry.result not in {"fail", "error"}:
            continue

        reason = entry.error_reason or "suite_error"
        rule_id = f"agent-harness/{reason}"
        rules.add(rule_id, reason, f"Suite execution error: {reason}")

        target_label = entry.scenario_id or entry.scenario_path
        message_text = f"Scenario '{target_label}' suite error ({reason})"
        if entry.evidence:
            message_text += f": {entry.evidence}"

        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL[entry.result],
                "message": {"text": message_text},
                "properties": {
                    "scenario_id": entry.scenario_id,
                    "scenario_path": entry.scenario_path,
                    "error_reason": reason,
                    "result": entry.result,
                    "evidence": entry.evidence,
                },
                "locations": locations,
            }
        )

    return _document(
        rules,
        sarif_results,
        {
            "mode": "suite",
            "overall_result": suite_result.result,
            "counts": suite_result.counts,
        },
    )
