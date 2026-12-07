# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The contract-suite harness (rules 12): one suite, run against a fake, in process, and over HTTP.

Each module's suite (``oaf_kernel/testing/<module>.py``) is a class ``Mxx<Name>Suite`` that
subclasses ``ContractSuite`` and is registered with ``@register_suite``; its methods are the
contract's section 7 tests by their exact names and use the fixture ``harness``. Importing this
module needs ``pytest``.
"""

import importlib.util
import sys
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from typing import ClassVar, Literal, Protocol

import pytest

from oaf_kernel.context import CredentialKind, TenantContext

Role = Literal["viewer", "operator", "builder", "admin", "owner"]
ROLE_ORDER: tuple[Role, ...] = ("viewer", "operator", "builder", "admin", "owner")

SKIP_REASON = "real_only"
#: The skip reason of a ``NEEDS_LIBRARY`` test while ``oaf_kernel.expressions`` does not exist.
NEEDS_LIBRARY_REASON = "needs_library"


class ContractHarness(Protocol):
    """What every suite's ``harness`` fixture provides, whichever implementation is behind it."""

    kind: Literal["fake", "in_process", "http"]

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext: ...

    async def advance(self, delta: timedelta) -> None: ...


# Suite class name -> tests that need a real database and are skipped against a fake.
REAL_ONLY: dict[str, frozenset[str]] = {}
# Suite class name -> tests that need the expression library (M08 section 6: the fake uses the real
# library, never a fake one). Phase 4 Task 0a writes them; they are skipped with reason
# ``needs_library`` only while ``oaf_kernel.expressions`` cannot be imported, so the day phase 4
# Task 2 ships the library they run, against every harness, and the skip is refused.
NEEDS_LIBRARY: dict[str, frozenset[str]] = {}
# Declaring suite module -> section 7 test name -> the phase that writes it. Deferred tests are
# not written now. Register through ``defer``, never by assigning here.
#
# Keyed by the module and not globally, because a dependent contract cites its definer's test by
# the same name, so two contracts must be able to carry one section 7 name and disagree about
# whether it is written yet. Not keyed by suite as ``REAL_ONLY`` is: ``REAL_ONLY``'s scope is the
# suite because a skip attaches to a collected test method, while a deferred name is written
# nowhere and so belongs to no suite class yet -- a contract whose section 7 is carried by several
# suites (M05, M10) does not say which of them will write it.
DEFERRED: dict[str, dict[str, int]] = {}
# Suite class name -> suite class.
SUITES: dict[str, type] = {}
# Resolved source file -> names of the suites defined *or subclassed* in it. A runner module
# (``test_m01_fake.py``) subclasses a suite it imported, so the suite's own module is not enough to
# know which suites a collecting file runs. Keyed by file, not by module name: two packages can
# each have a ``test_shared.py``.
SUITE_FILES: dict[str, set[str]] = {}


def _source_file(module_name: str) -> str | None:
    file = getattr(sys.modules.get(module_name), "__file__", None)
    return str(Path(file).resolve()) if file else None


def expression_library_available() -> bool:
    """Whether ``oaf_kernel.expressions`` (phase 4 Task 2) is installed."""
    return importlib.util.find_spec("oaf_kernel.expressions") is not None


def register_suite[S: type](suite: S) -> S:
    SUITES[suite.__name__] = suite
    return suite


class ContractSuite:
    """Base of every ``Mxx<Name>Suite``: skips the ``REAL_ONLY`` tests when run against a fake."""

    suite_name: ClassVar[str]

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        if ContractSuite in cls.__bases__:
            cls.suite_name = cls.__name__  # the suite proper; a runner subclass inherits it
        if (file := _source_file(cls.__module__)) is not None:
            SUITE_FILES.setdefault(file, set()).add(cls.suite_name)

    @pytest.fixture(autouse=True)
    def _skip_real_only_against_a_fake(
        self, request: pytest.FixtureRequest, harness: ContractHarness
    ) -> None:
        # Recorded for the audit plugin, which decides from this and not from the test's own say-so.
        request.node.oaf_harness_kind = harness.kind
        real_only = REAL_ONLY.get(self.suite_name, frozenset())
        if harness.kind == "fake" and request.node.originalname in real_only:
            pytest.skip(SKIP_REASON)
        needs_library = NEEDS_LIBRARY.get(self.suite_name, frozenset())
        if request.node.originalname in needs_library and not expression_library_available():
            pytest.skip(NEEDS_LIBRARY_REASON)


def _test_names(suite: type) -> set[str]:
    """The methods pytest would collect: ``test_`` callables not switched off by ``__test__``."""
    names: set[str] = set()
    for name in dir(suite):
        member = getattr(suite, name, None)
        if name.startswith("test_") and callable(member) and getattr(member, "__test__", True):
            names.add(name)
    return names


def unknown_real_only(
    suites: Mapping[str, type], real_only: Mapping[str, frozenset[str]]
) -> dict[str, list[str]]:
    """``real_only`` entries that name no test: per suite, the missing names (sorted)."""
    problems: dict[str, list[str]] = {}
    for suite_name, names in real_only.items():
        suite = suites.get(suite_name)
        have = _test_names(suite) if suite is not None else set()
        missing = sorted(names - have)
        if missing:
            problems[suite_name] = missing
    return problems


def defer(phases: Mapping[str, int], module: str) -> None:
    """Record ``phases`` (section 7 name -> the phase that writes it) for one contract module.

    ``module`` is the declaring module's ``__name__``. Two contracts declaring one name is normal
    -- three names are declared twice today -- but only one test is ever written, so they must
    agree about the phase, and a declaration that disagrees with any already registered is
    refused. It is whichever module imports second that raises, so the message names both and
    ``conflicting_phases`` reads the completed registry back for the whole picture.

    Nothing is written when it raises.
    """
    if not module:
        raise ValueError(
            "defer() needs the declaring module: a deferral with no module binds every contract"
        )
    for name, phase in phases.items():
        for other, declared in DEFERRED.items():
            if (before := declared.get(name)) is not None and before != phase:
                raise ValueError(
                    f"{other} defers {name} to phase {before}, so {module} cannot defer it to "
                    f"phase {phase}: the name is written once, so the two must agree"
                )
    DEFERRED.setdefault(module, {}).update(phases)


def conflicting_phases(
    deferred: Mapping[str, Mapping[str, int]],
) -> dict[str, dict[str, int]]:
    """Section 7 names declared by two modules that disagree about the phase: name -> each
    module's phase.

    Two contracts may both cite a name, but only one test is ever written, so two phases for it is
    a contradiction. A flat registry could not hold both and let import order pick the survivor;
    this one holds both, so something has to read them back.
    """
    phases: dict[str, dict[str, int]] = {}
    for module, names in deferred.items():
        for name, phase in names.items():
            phases.setdefault(name, {})[module] = phase
    return {n: by for n, by in phases.items() if len(set(by.values())) > 1}


def deferred_names_present(
    suites: Mapping[str, type], deferred: Mapping[str, Mapping[str, int]]
) -> list[str]:
    """Deferred names a suite of their own contract writes after all, as ``module:test_name``.

    A deferral binds the module that declared it and no other, so a name M01 defers may be written
    by M18's suite. An entry for a module that registers no suite has nothing to clash with, and
    is reported by ``set(DEFERRED) <= {s.__module__ for s in SUITES.values()}`` instead.
    """
    written: dict[str, set[str]] = {}
    for suite in suites.values():
        written.setdefault(suite.__module__, set()).update(_test_names(suite))
    problems: list[str] = []
    for module, names in deferred.items():
        problems.extend(f"{module}:{n}" for n in set(names) & written.get(module, set()))
    return sorted(problems)
