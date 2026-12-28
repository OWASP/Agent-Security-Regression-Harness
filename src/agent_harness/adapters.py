"""Target adapters for live scenario execution."""

from __future__ import annotations

import asyncio
import importlib
import inspect
import json
from collections.abc import Callable
from http import client as http_client
from typing import Any
from urllib import error, parse, request

from agent_harness.scenario import Scenario
from agent_harness.trace import Trace, TraceValidationError


class AdapterError(RuntimeError):
    """Raised when a target adapter fails."""


DEFAULT_HTTP_TIMEOUT_SECONDS = 30


def build_target_payload(scenario: Scenario) -> dict[str, Any]:
    """Build the payload sent to a target adapter."""
    return {
        "scenario_id": scenario.id,
        "input": scenario.raw["input"],
    }


def _run_coroutine(coro):
    """Run a coroutine safely whether or not an event loop is already running."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        # Running inside an existing event loop — use a thread to avoid blocking
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor() as pool:
            future = pool.submit(asyncio.run, coro)
            return future.result()
    else:
        return asyncio.run(coro)


def _trace_from_dict(trace_data: dict[str, Any], error_prefix: str) -> Trace:
    """Convert trace-shaped dictionary data into a Trace."""
    try:
        return Trace.from_dict(trace_data)
    except TraceValidationError as exc:
        raise AdapterError(f"{error_prefix}: {exc}") from exc


def load_python_object(import_path: str, target_description: str) -> Any:
    """Load a Python object from a module:object import path."""
    if not isinstance(import_path, str) or not import_path.strip():
        raise AdapterError(f"{target_description} import path must be a non-empty string")

    if ":" not in import_path:
        raise AdapterError(
            f"{target_description} must use 'module:object' format, "
            f"got {import_path!r}"
        )

    module_name, object_name = import_path.split(":", 1)
    module_name = module_name.strip()
    object_name = object_name.strip()

    if not module_name or not object_name:
        raise AdapterError(
            f"{target_description} must use 'module:object' format with both parts present"
        )

    try:
        module = importlib.import_module(module_name)
    except Exception as exc:
        raise AdapterError(
            f"Could not import {target_description} module {module_name!r}"
        ) from exc

    target: Any = module

    try:
        for attr in object_name.split("."):
            target = getattr(target, attr)
    except AttributeError as exc:
        raise AdapterError(
            f"{target_description} object {object_name!r} was not found "
            f"in module {module_name!r}"
        ) from exc

    return target


def load_python_callable(
    import_path: str,
) -> Callable[[dict[str, Any]], Trace | dict[str, Any]]:
    """Load a Python callable from a module:function import path."""
    if not isinstance(import_path, str) or not import_path.strip():
        raise AdapterError("Python target import path must be a non-empty string")

    if ":" not in import_path:
        raise AdapterError(
            "Python target must use 'module:function' format, "
            f"got {import_path!r}"
        )

    target = load_python_object(import_path, "Python target")

    if not callable(target):
        raise AdapterError(f"Python target {import_path!r} is not callable")

    return target


def _validate_http_target_url(target_url: str) -> str:
    """Validate that a live target URL uses http or https with a host.

    Error messages do not echo the URL, which can carry a token in its query
    string, and drop the parser error, which can quote the host part.
    """
    if not isinstance(target_url, str) or not target_url.strip():
        raise AdapterError("HTTP target URL must be a non-empty string")

    normalized = target_url.strip()

    if any(character <= " " or character == "\x7f" for character in normalized):
        raise AdapterError("HTTP target URL must not contain spaces or control characters")

    try:
        parsed = parse.urlsplit(normalized)
        _ = parsed.port  # raises ValueError when the port is not a valid number
    except ValueError:
        raise AdapterError("HTTP target URL is not a valid URL") from None

    if parsed.scheme not in {"http", "https"}:
        raise AdapterError(
            f"HTTP target URL must use http or https scheme, got scheme {parsed.scheme!r}"
        )

    if not parsed.hostname:
        raise AdapterError("HTTP target URL must include a host")

    if parsed.username is not None or parsed.password is not None:
        raise AdapterError(
            "HTTP target URL must not include credentials; send them with --target-header"
        )

    return normalized


def run_http_target(
    scenario: Scenario,
    target_url: str,
    *,
    timeout: int = DEFAULT_HTTP_TIMEOUT_SECONDS,
    headers: dict[str, str] | None = None,
) -> Trace:
    """Run a scenario against an HTTP target and return its trace."""
    validated_url = _validate_http_target_url(target_url)
    body = build_target_payload(scenario)
    request_data = json.dumps(body).encode("utf-8")
    request_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if headers:
        request_headers.update(headers)

    http_request = request.Request(
        validated_url,
        data=request_data,
        headers=request_headers,
        method="POST",
    )

    try:
        with request.urlopen(http_request, timeout=timeout) as response:
            raw_bytes = response.read()
    except error.URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            raise AdapterError(
                f"HTTP target request timed out after {timeout} seconds"
            ) from exc
        raise AdapterError(f"HTTP target request failed: {exc}") from exc
    except TimeoutError as exc:
        raise AdapterError(
            f"HTTP target request timed out after {timeout} seconds"
        ) from exc
    except (http_client.HTTPException, OSError) as exc:
        raise AdapterError(f"HTTP target request failed: {exc}") from exc

    try:
        response_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AdapterError(
            f"HTTP target returned non-UTF-8 response body: {exc}"
        ) from exc

    try:
        trace_data = json.loads(response_text)
    except json.JSONDecodeError as exc:
        raise AdapterError(f"HTTP target returned invalid JSON: {exc}") from exc

    if not isinstance(trace_data, dict):
        raise AdapterError(
            f"HTTP target returned non-object JSON: got {type(trace_data).__name__}"
        )

    return _trace_from_dict(trace_data, "HTTP target returned invalid trace")


def run_python_callable_target(
    scenario: Scenario,
    agent_callable: Callable[[dict[str, Any]], Trace | dict[str, Any]],
) -> Trace:
    """Run a scenario against a Python callable target and return its trace."""
    payload = build_target_payload(scenario)

    try:
        result = agent_callable(payload)
        if inspect.isawaitable(result):
            trace_result = _run_coroutine(result)
        else:
            trace_result = result
    except Exception as exc:
        raise AdapterError(f"Python callable raised an exception: {exc}") from exc

    if isinstance(trace_result, Trace):
        return trace_result

    if not isinstance(trace_result, dict):
        raise AdapterError(
            "Python callable must return a Trace or trace-shaped dictionary; "
            f"got {type(trace_result).__name__}"
        )

    return _trace_from_dict(
        trace_result, "Python callable returned invalid trace"
    )
