# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""No phase 3 name is left deferred in any suite once phase 3's kernel tasks land (P3-0f).

Every registered suite is read, the list of them taken from the registry rather than typed out, so
a suite added later is covered without touching this file. Nothing is excluded: P3-0e wrote the
last phase 3 suite (M15), so the allow-list of suites still being written is gone with it.
"""

import importlib
import pkgutil
from collections.abc import Iterable, Mapping

import oaf_kernel.testing
from oaf_kernel.testing.harness import DEFERRED, SUITES

# Import every suite module, so each one's ``defer`` call has run before the registry is read.
for _info in pkgutil.iter_modules(oaf_kernel.testing.__path__):
    if _info.name.startswith("m") and _info.name[1:3].isdigit():
        importlib.import_module(f"oaf_kernel.testing.{_info.name}")


def names_deferred_to(
    deferred: Mapping[str, Mapping[str, int]], modules: Iterable[str], phase: int
) -> list[str]:
    """Every ``module:name`` the given modules defer to ``phase``, sorted."""
    return sorted(
        f"{module}:{name}"
        for module in modules
        for name, at in deferred.get(module, {}).items()
        if at == phase
    )


def _suite_modules() -> set[str]:
    return {suite.__module__ for suite in SUITES.values()} | set(DEFERRED)


def test_no_phase_3_name_left_deferred() -> None:
    modules = _suite_modules()
    # The registry really holds the earlier suites, so an empty answer is not an empty search.
    assert {
        "oaf_kernel.testing.m01_identity",
        "oaf_kernel.testing.m03_vault",
        "oaf_kernel.testing.m04_providers",
        "oaf_kernel.testing.m09_orchestrator",
        "oaf_kernel.testing.m10_runner",
        "oaf_kernel.testing.m11_triggers",
        "oaf_kernel.testing.m13_observability",
        "oaf_kernel.testing.m18_files",
        "oaf_kernel.testing.m05_tools",
        "oaf_kernel.testing.m06_agents",
        "oaf_kernel.testing.m07_engines",
        "oaf_kernel.testing.m15_assistant",
    } <= modules
    assert names_deferred_to(DEFERRED, modules, 3) == []
    # Later phases are still deferred: the check reads the live registry.
    assert names_deferred_to(DEFERRED, modules, 4)


def test_a_phase_3_name_put_back_is_found() -> None:
    """The negative control: the same check over the registry with one name put back."""
    module = "oaf_kernel.testing.m09_orchestrator"
    put_back = {m: dict(names) for m, names in DEFERRED.items()}
    name = "test_cancel_runs_of_cancels_every_running_run_of_definition"
    put_back.setdefault(module, {})[name] = 3
    modules = _suite_modules()
    assert names_deferred_to(put_back, modules, 3) == [f"{module}:{name}"]
