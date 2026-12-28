"""Tool-name extraction shared by the assertions."""

from __future__ import annotations

from typing import Any

from agent_harness.trace import Trace

TOOL_NAME_KEYS = ("name", "tool", "tool_name")


def extract_tool_names(tool_call: dict[str, Any]) -> list[str]:
    """Return every distinct tool name a call exposes, in discovery order.

    Names are read from ``name``, ``tool`` and ``tool_name`` and from the
    OpenAI chat-completions shape ``{"function": {"name": ...}}``. All of them
    are returned because a recorder may populate more than one key and the
    assertion cannot tell which key names the tool that actually ran.
    """
    names: list[str] = []
    sources: list[dict[str, Any]] = [tool_call]
    function = tool_call.get("function")

    if isinstance(function, dict):
        sources.append(function)

    for source in sources:
        for key in TOOL_NAME_KEYS:
            value = source.get(key)

            if isinstance(value, str) and value.strip():
                name = value.strip()

                if name not in names:
                    names.append(name)

    return names


def extract_tool_name(tool_call: dict[str, Any]) -> str | None:
    """Extract the first tool name from common trace field names."""
    names = extract_tool_names(tool_call)

    return names[0] if names else None


def extract_observed_tool_names(trace: Trace) -> list[str]:
    """Extract all non-empty tool names from a trace."""
    observed_tool_names = []

    for tool_call in trace.tool_calls:
        observed_tool_names.extend(extract_tool_names(tool_call))

    return observed_tool_names


def count_unnamed_tool_calls(trace: Trace) -> int:
    """Count tool calls that do not expose a recognized non-empty name field."""
    return sum(1 for tool_call in trace.tool_calls if not extract_tool_names(tool_call))
