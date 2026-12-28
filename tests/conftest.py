"""Shared pytest hooks for optional integration tests."""

from __future__ import annotations

import pytest

_INTEGRATION_SKIP = pytest.mark.skip(
    reason="opt-in integration test; pass -m integration to run"
)


def pytest_collection_modifyitems(
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Skip integration-marked tests unless selected via exact -m integration."""
    markexpr = str(getattr(config.option, "markexpr", "") or "").strip()
    if markexpr == "integration":
        return

    for item in items:
        if item.get_closest_marker("integration") is not None:
            item.add_marker(_INTEGRATION_SKIP)
