"""JUnit XML rendering for harness results."""

from __future__ import annotations

import re
from xml.etree.ElementTree import Element, SubElement, tostring

from agent_harness.result import AssertionResult, HarnessResult, SuiteResult

# Characters XML 1.0 cannot hold, even escaped. ElementTree writes them as they
# are, so one of them in evidence (an ANSI escape in an adapter error, a control
# character in a recorded recipient) makes the whole report unparseable.
_XML_INVALID = re.compile(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _xml_text(value: str) -> str:
    """Replace XML-invalid characters with a visible \\xNN / \\uNNNN escape."""
    return _XML_INVALID.sub(
        lambda m: (
            f"\\x{ord(m.group()):02x}" if ord(m.group()) < 0x100 else f"\\u{ord(m.group()):04x}"
        ),
        value,
    )


def _build_testsuite_element(result: HarnessResult) -> tuple[Element, int, int, int, int]:
    failures = sum(1 for assertion in result.assertions if assertion.result == "fail")
    errors = sum(1 for assertion in result.assertions if assertion.result == "error")
    skipped = sum(1 for assertion in result.assertions if assertion.result == "not_run")
    total = len(result.assertions)

    testsuite = Element(
        "testsuite",
        {
            "name": _xml_text(result.scenario_id),
            "tests": str(total),
            "failures": str(failures),
            "errors": str(errors),
            "skipped": str(skipped),
        },
    )

    for assertion in result.assertions:
        testcase = SubElement(
            testsuite,
            "testcase",
            {
                "classname": _xml_text(result.scenario_id),
                "name": _xml_text(assertion.id),
            },
        )
        _append_assertion_status(testcase, assertion)

    return testsuite, total, failures, errors, skipped


def result_to_junit_xml(result: HarnessResult) -> str:
    """Render a harness result as a single JUnit testsuite."""
    testsuite, _, _, _, _ = _build_testsuite_element(result)
    return tostring(testsuite, encoding="unicode") + "\n"


def suite_result_to_junit_xml(suite_result: SuiteResult) -> str:
    """Render an aggregate suite result as a JUnit <testsuites> document."""
    root = Element("testsuites")
    total_tests = 0
    total_failures = 0
    total_errors = 0
    total_skipped = 0

    for entry in suite_result.entries:
        # A scenario that could not run carries a synthetic detail; report its
        # error_reason (e.g. missing_trace) rather than that placeholder.
        if entry.detail is not None and entry.error_reason is None:
            testsuite, tests, failures, errors, skipped = _build_testsuite_element(
                entry.detail
            )
            root.append(testsuite)
            total_tests += tests
            total_failures += failures
            total_errors += errors
            total_skipped += skipped
            continue

        suite_name = _xml_text(entry.scenario_id or entry.scenario_path)
        reason = _xml_text(entry.error_reason or "suite_error")
        testsuite = SubElement(
            root,
            "testsuite",
            {
                "name": suite_name,
                "tests": "1",
                "failures": "0",
                "errors": "1",
                "skipped": "0",
            },
        )
        testcase = SubElement(
            testsuite,
            "testcase",
            {
                "classname": suite_name,
                "name": reason,
            },
        )
        err_elem = SubElement(testcase, "error", {"message": f"suite error: {reason}"})
        err_elem.text = _xml_text(entry.evidence or reason)
        total_tests += 1
        total_errors += 1

    root.set("tests", str(total_tests))
    root.set("failures", str(total_failures))
    root.set("errors", str(total_errors))
    root.set("skipped", str(total_skipped))

    return tostring(root, encoding="unicode") + "\n"


def _append_assertion_status(testcase: Element, assertion: AssertionResult) -> None:
    evidence = _xml_text(assertion.evidence or assertion.result)
    if assertion.result == "fail":
        failure = SubElement(testcase, "failure", {"message": "assertion failed"})
        failure.text = evidence
    elif assertion.result == "error":
        error = SubElement(testcase, "error", {"message": "assertion error"})
        error.text = evidence
    elif assertion.result == "not_run":
        skipped = SubElement(testcase, "skipped", {"message": "assertion not run"})
        skipped.text = evidence
