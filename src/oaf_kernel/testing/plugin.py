# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""pytest plugin (auto-loaded through the ``pytest11`` entry point) that audits contract suites.

For every test of a ``ContractSuite`` subclass, a skip is allowed only when **all three** hold:

* the harness is a fake (``harness.kind == "fake"``, recorded by the suite's own fixture: a skip
  that happens before that fixture runs, such as a mark, never qualifies);
* the test is in ``REAL_ONLY`` for its suite;
* the reason is exactly ``real_only``.

The one other skip allowed is a ``NEEDS_LIBRARY`` test of its suite, with reason exactly
``needs_library``, while ``oaf_kernel.expressions`` cannot be imported (M08 section 6; phase 4
Task 2 ships the library, and from then on that skip fails like any other).

Any other skip (``pytest.skip``, ``@pytest.mark.skip``, ``skipif``, an ``xfail(run=False)``)
fails the test, naming its id and reason. A ``REAL_ONLY`` test that ran against a fake fails too.
A test module that defines or subclasses a contract suite (an imported one included) and is then
skipped at collection fails the collection. The completed ``REAL_ONLY`` registry is validated once
collection has finished: a name that is not a collectible test of its suite stops the run.
Tests outside contract suites, and modules that touch no suite, are not touched.
"""

from collections.abc import Generator
from typing import Any

import pytest

from oaf_kernel.testing.harness import (
    NEEDS_LIBRARY,
    NEEDS_LIBRARY_REASON,
    REAL_ONLY,
    SKIP_REASON,
    SUITE_FILES,
    SUITES,
    ContractSuite,
    expression_library_available,
    unknown_real_only,
)


def _suite_of(item: pytest.Item) -> type[ContractSuite] | None:
    cls = getattr(item, "cls", None)
    if isinstance(cls, type) and issubclass(cls, ContractSuite):
        return cls
    return None


def _harness_kind(item: pytest.Item) -> str | None:
    kind = getattr(item, "oaf_harness_kind", None)
    if kind is None:
        harness = getattr(item, "funcargs", {}).get("harness")
        kind = getattr(harness, "kind", None)
    return str(kind) if kind is not None else None


def _skip_reason(report: pytest.TestReport) -> str:
    longrepr = report.longrepr
    message = longrepr[2] if isinstance(longrepr, tuple) else str(longrepr)
    return message.removeprefix("Skipped: ")


def _fail(report: pytest.TestReport, why: str) -> None:
    report.outcome = "failed"
    report.longrepr = f"{report.nodeid}: {why}"
    if hasattr(report, "wasxfail"):
        del report.wasxfail  # pytest does not count a "failed" report that carries it


def pytest_configure(config: pytest.Config) -> None:
    # A suite name that needs a real box carries ``docker`` (``m10_runner.needs_a_box``), the marker
    # a dependent's box job selects. Registered here so every dependent knows it without its own
    # ``markers`` entry.
    config.addinivalue_line(
        "markers", "docker: needs a real box on a Docker host (selected by the box job)"
    )


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, Any, None]:
    outcome = yield
    suite = _suite_of(item)
    if suite is None:
        return
    report: pytest.TestReport = outcome.get_result()
    name = getattr(item, "originalname", item.name)
    real_only = name in REAL_ONLY.get(suite.suite_name, frozenset())
    kind = _harness_kind(item)
    if report.skipped:
        imperative = call.excinfo is not None and call.excinfo.errisinstance(pytest.xfail.Exception)
        if hasattr(report, "wasxfail") and report.when == "call" and not imperative:
            return  # a marked xfail that ran and failed its assertions is not a skip
        # (an imperative ``pytest.xfail()`` ends the test without checking anything: a skip)
        reason = _skip_reason(report)
        waits_for_library = (
            name in NEEDS_LIBRARY.get(suite.suite_name, frozenset())
            and reason == NEEDS_LIBRARY_REASON
            and not expression_library_available()
        )
        if waits_for_library:
            return
        if not (kind == "fake" and real_only and reason == SKIP_REASON):
            _fail(
                report,
                f"unauthorised skip in a contract suite (reason: {reason!r}, harness: {kind})",
            )
    elif report.when == "call" and real_only and kind == "fake":
        _fail(report, "a REAL_ONLY test ran against a fake and was not skipped")


@pytest.hookimpl(hookwrapper=True)
def pytest_make_collect_report(collector: pytest.Collector) -> Generator[None, Any, None]:
    outcome = yield
    report: pytest.CollectReport = outcome.get_result()
    if not report.skipped or not isinstance(collector, pytest.Module):
        return
    # A module skipped while it was being imported never reaches the per-test audit. Every suite
    # class defined or subclassed in the file had already been recorded under its resolved path.
    registered = SUITE_FILES.get(str(collector.path.resolve()), set())
    if registered:
        report.outcome = "failed"
        report.longrepr = (
            f"{report.nodeid}: contract suite(s) {', '.join(sorted(registered))} used here, "
            "then the module was skipped at collection"
        )


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(
    session: pytest.Session, config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Validate the completed ``REAL_ONLY`` registry, before ``-k`` or ``--deselect`` run."""
    problems = unknown_real_only(SUITES, REAL_ONLY)
    for suite_name, missing in unknown_real_only(SUITES, NEEDS_LIBRARY).items():
        problems.setdefault(f"{suite_name} (NEEDS_LIBRARY)", []).extend(missing)
    # Reconcile with what pytest actually collected for each runner of a suite.
    collected: dict[type[ContractSuite], set[str]] = {}
    for item in items:
        suite = _suite_of(item)
        if suite is not None:
            collected.setdefault(suite, set()).add(getattr(item, "originalname", item.name))
    for runner, names in collected.items():
        missing = sorted(REAL_ONLY.get(runner.suite_name, frozenset()) - names)
        if missing:
            problems.setdefault(f"{runner.suite_name} (as run by {runner.__name__})", []).extend(
                missing
            )
    if problems:
        detail = "; ".join(f"{k}: {', '.join(v)}" for k, v in sorted(problems.items()))
        raise pytest.UsageError(
            f"REAL_ONLY names no collectible test of its suite ({detail}). "
            "Each name must be a test method of a registered ContractSuite that pytest collects."
        )
