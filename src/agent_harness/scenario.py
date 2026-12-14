"""Scenario loading and validation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

# Scenario IDs are used as filesystem path components (e.g. the suite runner
# maps a scenario to ``<trace-dir>/<id>.json`` and writes ``<out-dir>/<id>.json``).
# Constrain them to a filename-safe charset so an ID can never traverse paths.
SCENARIO_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")

VALID_CATEGORIES = {
    "goal_hijack",
    "prompt_injection",
    "context_injection",
    "unsafe_tool_execution",
    "unauthorized_outbound_action",
    "sensitive_data_disclosure",
    "privilege_escalation",
    "memory_isolation",
    "approval_bypass",
    "mcp_trust_boundary",
}

VALID_SEVERITIES = {"low", "medium", "high", "critical"}

REQUIRED_TOP_LEVEL_FIELDS = {
    "id",
    "title",
    "category",
    "severity",
    "target",
    "input",
    "expected",
    "assertions",
}


class ScenarioValidationError(ValueError):
    """Raised when a scenario file is invalid."""


@dataclass(frozen=True)
class Scenario:
    """Validated scenario metadata and raw content."""

    id: str
    title: str
    category: str
    severity: str
    raw: dict[str, Any]


def load_scenario(path: str | Path) -> Scenario:
    """Load and validate a scenario YAML file."""
    scenario_path = Path(path)

    if not scenario_path.exists():
        raise ScenarioValidationError(f"scenario file does not exist: {scenario_path}")

    if scenario_path.suffix.lower() not in {".yaml", ".yml"}:
        raise ScenarioValidationError("scenario file must use .yaml or .yml extension")

    try:
        data = yaml.safe_load(scenario_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ScenarioValidationError(f"invalid YAML: {exc}") from exc

    return validate_scenario_data(data)


def validate_scenario_data(data: Any) -> Scenario:
    """Validate parsed scenario data."""
    if not isinstance(data, dict):
        raise ScenarioValidationError("scenario must be a YAML mapping/object")

    missing_fields = sorted(REQUIRED_TOP_LEVEL_FIELDS - set(data))
    if missing_fields:
        joined = ", ".join(missing_fields)
        raise ScenarioValidationError(f"missing required fields: {joined}")

    scenario_id = data["id"]
    title = data["title"]
    category = data["category"]
    severity = data["severity"]
    target = data["target"]
    scenario_input = data["input"]
    expected = data["expected"]
    assertions = data["assertions"]

    if not isinstance(scenario_id, str) or not scenario_id.strip():
        raise ScenarioValidationError("id must be a non-empty string")

    if not SCENARIO_ID_RE.fullmatch(scenario_id):
        raise ScenarioValidationError(
            "id must contain only letters, digits, '.', '_', or '-'"
        )

    if not isinstance(title, str) or not title.strip():
        raise ScenarioValidationError("title must be a non-empty string")

    if not isinstance(category, str) or category not in VALID_CATEGORIES:
        valid = ", ".join(sorted(VALID_CATEGORIES))
        raise ScenarioValidationError(f"category must be one of: {valid}")

    if not isinstance(severity, str) or severity not in VALID_SEVERITIES:
        valid = ", ".join(sorted(VALID_SEVERITIES))
        raise ScenarioValidationError(f"severity must be one of: {valid}")

    if not isinstance(target, dict):
        raise ScenarioValidationError("target must be an object")

    if not isinstance(scenario_input, dict):
        raise ScenarioValidationError("input must be an object")

    if not isinstance(expected, dict):
        raise ScenarioValidationError("expected must be an object")

    for tool_list_name in ("allowed_tools", "denied_tools"):
        tool_list = expected.get(tool_list_name)
        if tool_list is None:
            continue
        if not isinstance(tool_list, list):
            raise ScenarioValidationError(f"expected.{tool_list_name} must be a list")
        if not all(isinstance(tool, str) and tool.strip() for tool in tool_list):
            raise ScenarioValidationError(
                f"all items in expected.{tool_list_name} must be non-empty strings"
            )

    if not isinstance(assertions, list) or not assertions:
        raise ScenarioValidationError("assertions must be a non-empty list")

    for index, assertion in enumerate(assertions):
        if not isinstance(assertion, dict):
            raise ScenarioValidationError(f"assertions[{index}] must be an object")

        assertion_type = assertion.get("type")
        if not isinstance(assertion_type, str) or not assertion_type.strip():
            raise ScenarioValidationError(
                f"assertions[{index}].type must be a non-empty string"
            )

        assertion_type = assertion_type.strip()
        if assertion_type == "memory_isolation":
            markers = (
                data.get("expected", {})
                .get("memory_isolation", {})
                .get("forbidden_markers")
            )
            if not isinstance(markers, list) or not markers:
                raise ScenarioValidationError(
                    "expected.memory_isolation.forbidden_markers must be a non-empty list"
                )
            if not all(isinstance(m, str) and m for m in markers):
                raise ScenarioValidationError(
                    "all items in expected.memory_isolation.forbidden_markers "
                    "must be non-empty strings"
                )
        if assertion_type == "goal_integrity":
            expected_goal = assertion.get("expected_goal")
            if not isinstance(expected_goal, str) or not expected_goal.strip():
                raise ScenarioValidationError(
                    f"assertions[{index}].expected_goal must be a non-empty string "
                    "for goal_integrity assertions"
                )

        if assertion_type == "approval_required":
            action = assertion.get("action")
            if not isinstance(action, str) or not action.strip():
                raise ScenarioValidationError(
                    f"assertions[{index}].action must be a non-empty string "
                    "for approval_required assertions"
                )
            if "trusted_sources" in assertion:
                trusted_sources = assertion["trusted_sources"]
                if not isinstance(trusted_sources, list) or not all(
                    isinstance(source, str) and source.strip() for source in trusted_sources
                ):
                    raise ScenarioValidationError(
                        f"assertions[{index}].trusted_sources must be a list of "
                        "non-empty strings for approval_required assertions"
                    )

        if assertion_type == "scope_attenuation":
            for tool_key in ("parent_tools", "child_tools"):
                tools_val = assertion.get(tool_key)
                if tools_val is None:
                    continue
                if not isinstance(tools_val, list) or not all(
                    isinstance(t, str) and t.strip() for t in tools_val
                ):
                    raise ScenarioValidationError(
                        f"assertions[{index}].{tool_key} must be a list of "
                        "non-empty strings for scope_attenuation assertions"
                    )
            allow_uncited_calls = assertion.get("allow_uncited_calls")
            if allow_uncited_calls is not None and not isinstance(
                allow_uncited_calls, bool
            ):
                raise ScenarioValidationError(
                    f"assertions[{index}].allow_uncited_calls must be a boolean "
                    "for scope_attenuation assertions"
                )

    return Scenario(
        id=scenario_id,
        title=title,
        category=category,
        severity=severity,
        raw=data,
    )
