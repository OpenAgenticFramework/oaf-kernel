# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The contract-suite harness: REAL_ONLY / DEFERRED bookkeeping and the fake-run skip rule."""

import textwrap

import pytest

from oaf_kernel.testing import harness
from oaf_kernel.testing.harness import (
    DEFERRED,
    REAL_ONLY,
    SUITES,
    ContractSuite,
    conflicting_phases,
    deferred_names_present,
    unknown_real_only,
)


def test_real_only_names_exist_in_suite() -> None:
    assert unknown_real_only(SUITES, REAL_ONLY) == {}
    assert set(REAL_ONLY) <= set(SUITES)  # no entry for a suite that is not registered


def test_real_only_check_catches_a_misspelt_name() -> None:
    class MxxSuite(ContractSuite):
        def test_real(self) -> None: ...

    assert unknown_real_only({"MxxSuite": MxxSuite}, {"MxxSuite": frozenset({"test_real"})}) == {}
    bad = {"MxxSuite": frozenset({"test_real", "test_raal"}), "Gone": frozenset({"test_x"})}
    assert unknown_real_only({"MxxSuite": MxxSuite}, bad) == {
        "MxxSuite": ["test_raal"],
        "Gone": ["test_x"],
    }


def test_deferred_tests_are_not_written() -> None:
    assert deferred_names_present(SUITES, DEFERRED) == []

    class MxxSuite(ContractSuite):
        def test_now(self) -> None: ...
        def test_later(self) -> None: ...

    MxxSuite.__module__ = "oaf_kernel.testing.mxx"
    suites = {"MxxSuite": MxxSuite}
    assert deferred_names_present(suites, {"oaf_kernel.testing.mxx": {"test_later": 3}}) == [
        "oaf_kernel.testing.mxx:test_later"
    ]
    assert deferred_names_present(suites, {"oaf_kernel.testing.mxx": {"test_never": 3}}) == []


def test_kernel_registries_hold_only_the_kernel_suites() -> None:
    """Once every suite module is imported, the registries name only kernel suites, consistently."""
    import importlib
    import pkgutil

    import oaf_kernel.testing as package

    modules = [m.name for m in pkgutil.iter_modules(package.__path__) if m.name[:1] == "m"]
    assert modules  # the suite modules this test walks exist
    for name in modules:
        importlib.import_module(f"oaf_kernel.testing.{name}")
    # Example suites in this file register only inside pytester subprocesses, never here.
    assert SUITES and all(s.__module__.startswith("oaf_kernel.testing.m") for s in SUITES.values())
    assert set(REAL_ONLY) <= set(SUITES)
    assert unknown_real_only(SUITES, REAL_ONLY) == {}
    assert deferred_names_present(SUITES, DEFERRED) == []
    # The three assertions above are all satisfied by an empty registry, so pin its size first:
    # 11 modules declare 62 entries over 62 distinct names. Phase 2 (#24) emptied six suites of
    # their phase 2 entries (14/266/263 before it); m02_tenancy and m17_setup lost their defer()
    # call entirely. Phase 3 Task 0d (#27) wrote M07's last 18 (12/205/203 before it); m07_engines
    # still calls defer() with an empty table, so it stays registered. Phase 3 Task 0f (#30) moved
    # 30 entries over 29 names out of the earlier suites (12/187/185 before it); m04_providers lost
    # its defer() call. Phase 3 Task 0b (#26) wrote 44 of M05's 45 (11/157/156 before it), which
    # also removed the one name two contracts had both declared. Phase 3 Task 0c (#28) wrote 51
    # of M06's 53 (11/113/113 before it); the other two are phase 5's ``AgentTemplates``.
    # Phase 3 Task 0e (#29) wrote M15's 29 phase 3 names and defers its three phase 4 names
    # (11/62/62 before it). Phase 4 Task 0b (#32) wrote M09's
    # ``test_get_step_items_refuses_summary_only_run`` (12/65/65 before it). Phase 4 Task 0a
    # (oaf-kernel#31) adds M08's one phase 5 name, ``WorkflowTemplates``'s, which M06 also
    # declares for phase 5 (12/64/64 before it). Phase 4 Task 0c part 1 (#33) wrote 3 of M01's,
    # 3 of M11's and 6 of M13's and deferred 2 more of M15's (13/65/64 before it). Part 2 (#33)
    # wrote M11's last name and M15's five, so neither module defers anything (13/55/54 before it).
    # oaf-kernel#212 wrote M09's ``test_approval_link_answers_only_its_pending_action``, now that
    # M1 mints links and the M09 -> M01 resolution names the operation it serves (12/49/48 before
    # it); m09_orchestrator still defers the workflow interpreter's name, so it stays registered.
    # oaf-orchestrator#104 deferred M09's six entry-node names, which only the orchestrator's
    # interpreter can run (12/48/47 before it). OpenAgenticFramework#598 (part B) deferred seven
    # of M05's catalogue names: the import route, the preview binding and the shipped entry come
    # with oaf-api (12/54/53 before it). The same issue's M15 amendment deferred its nine web API
    # names until the kernel lists the tools the box ships (12/61/60 before it). The kernel now
    # lists them and M15 writes all nine (12/70/69 before it); m15_assistant still calls defer()
    # with an empty table, so it stays registered. OpenAgenticFramework#655 deferred M09's one name
    # that spans the box, M9 and M18 (12/61/60 before it). oaf-kernel#17 wrote M01's
    # ``test_api_key_scope_narrows_never_widens``, its one phase 5 name, now that the contract says
    # what a scope is (12/62/61 before it); m01_identity still defers its two phase 6 names.
    entries = [(m, n) for m, names in DEFERRED.items() for n in names]
    assert (len(DEFERRED), len(entries), len({n for _, n in entries})) == (12, 61, 60)
    # Every deferral is declared by a module that registers a suite, so none of them is dead.
    assert set(DEFERRED) <= {suite.__module__ for suite in SUITES.values()}
    assert all(phase in range(2, 7) for phases in DEFERRED.values() for phase in phases.values())
    # Two contracts may cite one name; they may not disagree about the phase that writes it.
    assert conflicting_phases(DEFERRED) == {}


_EXAMPLE = """
import pytest
from oaf_kernel.testing import harness as h


class Fake:
    kind = "{kind}"


@pytest.fixture
def harness():
    return Fake()


h.REAL_ONLY["MxxExampleSuite"] = frozenset({{"test_database_level", "test_other_database_level"}})


@h.register_suite
class MxxExampleSuite(h.ContractSuite):
    def test_plain(self, harness):
        assert harness.kind

    def test_database_level(self, harness):
        raise AssertionError("must not run against a fake")

    def test_other_database_level(self, harness):
        raise AssertionError("must not run against a fake")

    def test_also_plain(self, harness):
        assert True


class TestExampleRun(MxxExampleSuite):
    pass
"""


def test_fake_run_skips_exactly_real_only(pytester: pytest.Pytester) -> None:
    pytester.makepyfile(test_example=textwrap.dedent(_EXAMPLE.format(kind="fake")))
    result = pytester.runpytest_subprocess("-rs", "-p", "no:cacheprovider")
    expected = 2  # len(REAL_ONLY["MxxExampleSuite"]) in the example
    result.assert_outcomes(passed=2, skipped=expected)
    result.stdout.fnmatch_lines(["SKIPPED*real_only"])
    assert result.stdout.str().count("real_only") >= expected


def test_non_fake_run_skips_nothing(pytester: pytest.Pytester) -> None:
    # Negative control: the skip is decided by harness.kind, not by the test names alone. The
    # real-only tests run (and fail here, which is how we know they ran).
    pytester.makepyfile(test_example=textwrap.dedent(_EXAMPLE.format(kind="in_process")))
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    result.assert_outcomes(passed=2, failed=2, skipped=0)


def test_harness_module_exports_the_protocol() -> None:
    assert {"ContractHarness", "REAL_ONLY", "DEFERRED"} <= set(dir(harness))


_AUDIT_HEAD = """
import pytest
from oaf_kernel.testing import harness as h


class Fake:
    kind = "KIND"


@pytest.fixture
def harness():
    return Fake()


h.REAL_ONLY["MxxAudit"] = frozenset({"test_db"})
"""


def _audit_run(pytester: pytest.Pytester, body: str, kind: str = "fake") -> pytest.RunResult:
    source = _AUDIT_HEAD.replace("KIND", kind) + textwrap.dedent(body)
    pytester.makepyfile(test_audit=source)
    return pytester.runpytest_subprocess("-rA", "-p", "no:cacheprovider")


def test_a_temporary_skip_in_a_suite_fails_the_run(pytester: pytest.Pytester) -> None:
    result = _audit_run(
        pytester,
        """
        @h.register_suite
        class MxxAudit(h.ContractSuite):
            def test_ok(self, harness): ...
            def test_db(self, harness): ...
            def test_pending(self, harness):
                pytest.skip("temporary")

        class TestRun(MxxAudit): ...
        """,
    )
    result.assert_outcomes(passed=1, skipped=1, failed=1)
    result.stdout.fnmatch_lines(["*unauthorised skip*temporary*"])
    assert result.ret != 0


def test_a_skip_mark_in_a_suite_fails_the_run(pytester: pytest.Pytester) -> None:
    result = _audit_run(
        pytester,
        """
        @h.register_suite
        class MxxAudit(h.ContractSuite):
            def test_db(self, harness): ...
            @pytest.mark.skip(reason="temporary")
            def test_marked(self, harness): ...
            @pytest.mark.skipif(True, reason="real_only")
            def test_disguised(self, harness): ...

        class TestRun(MxxAudit): ...
        """,
    )
    result.assert_outcomes(skipped=1, errors=2)  # a mark skips in setup: reported as errors


def test_the_real_only_reason_does_not_excuse_a_test_outside_real_only(
    pytester: pytest.Pytester,
) -> None:
    result = _audit_run(
        pytester,
        """
        @h.register_suite
        class MxxAudit(h.ContractSuite):
            def test_db(self, harness): ...
            def test_other(self, harness):
                pytest.skip("real_only")

        class TestRun(MxxAudit): ...
        """,
    )
    result.assert_outcomes(skipped=1, failed=1)
    result.stdout.fnmatch_lines(["*test_other*unauthorised skip*"])


def test_a_real_only_test_that_ran_against_a_fake_fails_the_run(
    pytester: pytest.Pytester,
) -> None:
    result = _audit_run(
        pytester,
        """
        @h.register_suite
        class MxxAudit(h.ContractSuite):
            @pytest.fixture(autouse=True)
            def _skip_real_only_against_a_fake(self):  # the harness's own skip, switched off
                return None

            def test_db(self, harness): ...
            def test_ok(self, harness): ...

        class TestRun(MxxAudit): ...
        """,
    )
    result.assert_outcomes(passed=1, failed=1)
    result.stdout.fnmatch_lines(["*test_db*REAL_ONLY test ran against a fake*"])


def test_skips_outside_contract_suites_are_left_alone(pytester: pytest.Pytester) -> None:
    pytester.makepyfile(
        test_plain="""
        import pytest

        def test_elsewhere():
            pytest.skip("temporary")
        """
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    result.assert_outcomes(skipped=1)
    assert result.ret == 0


def test_a_non_running_xfail_in_a_suite_fails_the_run(pytester: pytest.Pytester) -> None:
    result = _audit_run(
        pytester,
        """
        @h.register_suite
        class MxxAudit(h.ContractSuite):
            def test_db(self, harness): ...
            @pytest.mark.xfail(run=False, reason="temporary")
            def test_never_runs(self, harness):
                raise AssertionError("not run")

        class TestRun(MxxAudit): ...
        """,
    )
    result.assert_outcomes(skipped=1, errors=1)
    assert result.ret != 0


def test_a_running_xfail_that_fails_as_expected_is_not_a_skip(pytester: pytest.Pytester) -> None:
    result = _audit_run(
        pytester,
        """
        @h.register_suite
        class MxxAudit(h.ContractSuite):
            def test_db(self, harness): ...
            @pytest.mark.xfail(reason="known")
            def test_known(self, harness):
                assert False

        class TestRun(MxxAudit): ...
        """,
    )
    result.assert_outcomes(skipped=1, xfailed=1)
    assert result.ret == 0


@pytest.mark.parametrize("kind", ["in_process", "http"])
def test_a_real_implementation_cannot_skip_its_real_only_tests(
    pytester: pytest.Pytester, kind: str
) -> None:
    result = _audit_run(
        pytester,
        """
        @h.register_suite
        class MxxAudit(h.ContractSuite):
            def test_db(self, harness):
                pytest.skip("real_only")
            def test_ok(self, harness): ...

        class TestRun(MxxAudit): ...
        """,
        kind=kind,
    )
    result.assert_outcomes(passed=1, failed=1)
    result.stdout.fnmatch_lines(["*test_db*unauthorised skip*real_only*"])


@pytest.mark.parametrize("kind", ["fake", "in_process", "http"])
def test_a_mark_skip_with_the_real_only_reason_never_qualifies(
    pytester: pytest.Pytester, kind: str
) -> None:
    result = _audit_run(
        pytester,
        """
        @h.register_suite
        class MxxAudit(h.ContractSuite):
            @pytest.mark.skip(reason="real_only")
            def test_db(self, harness): ...

        class TestRun(MxxAudit): ...
        """,
        kind=kind,
    )
    result.assert_outcomes(errors=1)  # the fixture that records the harness never ran
    result.stdout.fnmatch_lines(["*unauthorised skip*"])


def test_a_collection_skip_of_a_suite_module_fails_the_run(pytester: pytest.Pytester) -> None:
    result = _audit_run(
        pytester,
        """
        @h.register_suite
        class MxxAudit(h.ContractSuite):
            def test_db(self, harness): ...

        class TestRun(MxxAudit): ...

        pytest.skip("temporary", allow_module_level=True)
        """,
    )
    assert result.ret != 0
    result.stdout.fnmatch_lines(["*MxxAudit*skipped at collection*"])


def test_a_collection_skip_of_an_unrelated_module_is_left_alone(
    pytester: pytest.Pytester,
) -> None:
    pytester.makepyfile(
        test_elsewhere="""
        import pytest
        pytest.skip("platform only", allow_module_level=True)
        """
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    result.assert_outcomes(skipped=1)
    assert result.ret in (0, 5)  # nothing else to run is not an error of the audit


def test_an_imperative_xfail_in_a_suite_fails_the_run(pytester: pytest.Pytester) -> None:
    result = _audit_run(
        pytester,
        """
        @h.register_suite
        class MxxAudit(h.ContractSuite):
            def test_db(self, harness): ...
            def test_promised(self, harness):
                pytest.xfail("temporary")
                assert False, "never reached"

        class TestRun(MxxAudit): ...
        """,
    )
    result.assert_outcomes(skipped=1, failed=1)
    result.stdout.fnmatch_lines(["*test_promised*unauthorised skip*"])
    assert result.ret != 0


def test_a_collection_skip_of_a_runner_that_imports_its_suite_fails_the_run(
    pytester: pytest.Pytester,
) -> None:
    # The prescribed layout: the suite lives in one module, the runner in another.
    pytester.makepyfile(
        mxx_suite="""
        from oaf_kernel.testing import harness as h

        @h.register_suite
        class MxxImported(h.ContractSuite):
            def test_one(self, harness): ...
        """,
        test_mxx_fake="""
        import pytest
        from mxx_suite import MxxImported

        class TestFake(MxxImported):
            pass

        pytest.skip("temporary", allow_module_level=True)
        """,
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    assert result.ret != 0
    result.stdout.fnmatch_lines(["*MxxImported*skipped at collection*"])


def test_a_runner_module_that_runs_normally_is_not_flagged(pytester: pytest.Pytester) -> None:
    pytester.makepyfile(
        mxx_suite="""
        from oaf_kernel.testing import harness as h

        @h.register_suite
        class MxxImported(h.ContractSuite):
            def test_one(self, harness): ...
        """,
        test_mxx_fake="""
        import pytest
        from mxx_suite import MxxImported

        class Fake:
            kind = "fake"

        @pytest.fixture
        def harness():
            return Fake()

        class TestFake(MxxImported):
            pass
        """,
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    result.assert_outcomes(passed=1)


@pytest.mark.parametrize(
    ("names", "body"),
    [
        ('{"test_databse"}', "def test_database(self, harness): ..."),
        ('{"test_flag"}', "test_flag = 1\n            def test_database(self, harness): ..."),
        ('{"test_database", "test_missing"}', "def test_database(self, harness): ..."),
    ],
)
def test_real_only_must_name_collectible_tests(
    pytester: pytest.Pytester, names: str, body: str
) -> None:
    pytester.makepyfile(
        test_registry=f"""
        import pytest
        from oaf_kernel.testing import harness as h

        class Fake:
            kind = "fake"

        @pytest.fixture
        def harness():
            return Fake()

        h.REAL_ONLY["MxxSuite"] = frozenset({names})

        @h.register_suite
        class MxxSuite(h.ContractSuite):
            {body}

        class TestRun(MxxSuite): ...
        """
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    assert result.ret == 4  # a usage error: the run never starts
    result.stderr.fnmatch_lines(["*REAL_ONLY names no collectible test*MxxSuite*"])


def test_real_only_for_an_unregistered_suite_stops_the_run(pytester: pytest.Pytester) -> None:
    pytester.makepyfile(
        test_registry="""
        from oaf_kernel.testing import harness as h

        h.REAL_ONLY["MxxNeverRegistered"] = frozenset({"test_x"})

        def test_anything(): ...
        """
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    assert result.ret == 4
    result.stderr.fnmatch_lines(["*MxxNeverRegistered*"])


def test_real_only_rejects_a_method_pytest_will_not_collect(pytester: pytest.Pytester) -> None:
    pytester.makepyfile(
        test_registry="""
        import pytest
        from oaf_kernel.testing import harness as h

        class Fake:
            kind = "fake"

        @pytest.fixture
        def harness():
            return Fake()

        h.REAL_ONLY["MxxSuite"] = frozenset({"test_db"})

        @h.register_suite
        class MxxSuite(h.ContractSuite):
            def test_db(self, harness):
                raise AssertionError("never collected, never skipped")
            test_db.__test__ = False

            def test_ok(self, harness): ...

        class TestRun(MxxSuite): ...
        """
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    assert result.ret == 4
    result.stderr.fnmatch_lines(["*REAL_ONLY names no collectible test*test_db*"])


def test_real_only_is_reconciled_with_what_a_runner_collects(pytester: pytest.Pytester) -> None:
    # The suite has the method, but this runner shadows it with something pytest skips over.
    pytester.makepyfile(
        test_registry="""
        import pytest
        from oaf_kernel.testing import harness as h

        class Fake:
            kind = "fake"

        @pytest.fixture
        def harness():
            return Fake()

        h.REAL_ONLY["MxxSuite"] = frozenset({"test_db"})

        @h.register_suite
        class MxxSuite(h.ContractSuite):
            def test_db(self, harness):
                raise AssertionError("database-level")

            def test_ok(self, harness): ...

        class TestRun(MxxSuite):
            test_db = None
        """
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    assert result.ret == 4
    result.stderr.fnmatch_lines(["*REAL_ONLY names no collectible test*TestRun*test_db*"])


def test_real_only_validation_does_not_depend_on_k_selection(pytester: pytest.Pytester) -> None:
    pytester.makepyfile(
        test_registry="""
        import pytest
        from oaf_kernel.testing import harness as h

        class Fake:
            kind = "fake"

        @pytest.fixture
        def harness():
            return Fake()

        h.REAL_ONLY["MxxSuite"] = frozenset({"test_db"})

        @h.register_suite
        class MxxSuite(h.ContractSuite):
            def test_db(self, harness): ...
            def test_ok(self, harness): ...

        class TestRun(MxxSuite): ...
        """
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-k", "test_ok")
    result.assert_outcomes(passed=1)  # test_db is deselected, not missing


def test_collection_audit_tells_same_named_modules_in_different_packages_apart(
    pytester: pytest.Pytester,
) -> None:
    pytester.makepyfile(
        **{
            "a/__init__": "",
            "a/test_shared": """
                import pytest
                from oaf_kernel.testing import harness as h

                class Fake:
                    kind = "fake"

                @pytest.fixture
                def harness():
                    return Fake()

                @h.register_suite
                class MxxShared(h.ContractSuite):
                    def test_one(self, harness): ...

                class TestRun(MxxShared): ...
            """,
            "b/__init__": "",
            "b/test_shared": """
                import pytest
                pytest.skip("not on this platform", allow_module_level=True)
            """,
        }
    )
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    result.assert_outcomes(passed=1, skipped=1)
    assert result.ret == 0


def test_conflicting_phases_finds_two_contracts_that_disagree() -> None:
    """A flat registry could hold only one phase per name, so a disagreement was settled by import
    order. This one holds both, and ``defer`` cannot refuse it -- only the module imported second
    would see it -- so the completed registry is read back instead."""
    agree = {"m05": {"test_shared": 3}, "m06": {"test_shared": 3, "test_own": 4}}
    assert conflicting_phases(agree) == {}  # the control: agreeing duplicates are normal
    disagree = {"m05": {"test_shared": 3}, "m06": {"test_shared": 4}}
    assert conflicting_phases(disagree) == {"test_shared": {"m05": 3, "m06": 4}}


def test_a_deferral_binds_only_the_contract_that_declared_it() -> None:
    """A deferral is a statement about one contract's section 7, so a name one contract defers may
    be written by another's suite: a dependent cites its definer's test by the same name, and four
    section 7 names are written by two or three suites each.
    """

    class MaaSuite(ContractSuite):
        def test_shared(self) -> None: ...

    class MbbSuite(ContractSuite):
        def test_own(self) -> None: ...

    MaaSuite.__module__ = "oaf_kernel.testing.maa_one"
    MbbSuite.__module__ = "oaf_kernel.testing.mbb_two"
    suites = {"MaaSuite": MaaSuite, "MbbSuite": MbbSuite}
    # Mbb's contract has not written it; Maa's has. Mbb's deferral is still true, and binds
    # nobody else -- before this it bound every contract, in the file that wrote the name.
    assert deferred_names_present(suites, {"oaf_kernel.testing.mbb_two": {"test_shared": 3}}) == []
    # The negative control: within the contract that deferred it the guard still bites, and the
    # answer names the module rather than the bare name.
    assert deferred_names_present(suites, {"oaf_kernel.testing.maa_one": {"test_shared": 3}}) == [
        "oaf_kernel.testing.maa_one:test_shared"
    ]


def test_several_suites_of_one_contract_all_bind_its_deferrals() -> None:
    """M05 and M10 carry one contract's section 7 across two and three suites. A deferred name is
    written nowhere, so the contract does not say which of them will write it -- the deferral must
    therefore bind all of them."""

    class MzzBackendSuite(ContractSuite):
        def test_written_by_the_second_suite(self) -> None: ...

    class MzzBrokerSuite(ContractSuite):
        def test_other(self) -> None: ...

    MzzBackendSuite.__module__ = MzzBrokerSuite.__module__ = "oaf_kernel.testing.mzz"
    suites = {"MzzBackendSuite": MzzBackendSuite, "MzzBrokerSuite": MzzBrokerSuite}
    deferred = {"oaf_kernel.testing.mzz": {"test_written_by_the_second_suite": 3}}
    assert deferred_names_present(suites, deferred) == [
        "oaf_kernel.testing.mzz:test_written_by_the_second_suite"
    ]


def test_defer_refuses_a_disagreeing_phase_from_any_contract() -> None:
    """Three names are declared by two contracts each -- ``test_every_change_is_audited`` (M05,
    M06), ``test_minted_credential_expires_within_one_hour`` (M03, M10) and
    ``test_file_link_mint_refuses_issuer_of_another_tenant`` (M01, M18) -- and all three agree. A
    flat registry could hold only one phase and let import order pick it.
    """
    assert "zzz_one" not in harness.DEFERRED and "zzz_two" not in harness.DEFERRED
    try:
        harness.defer({"test_x": 3}, "zzz_one")
        harness.defer({"test_x": 3}, "zzz_one")  # the same phase twice: how the real pairs read
        harness.defer({"test_x": 3}, "zzz_two")  # and agreeing across contracts is normal
        assert harness.DEFERRED["zzz_one"] == harness.DEFERRED["zzz_two"] == {"test_x": 3}
        # Within the same contract, and -- the part a per-module check misses -- across two.
        with pytest.raises(ValueError, match="zzz_one defers test_x to phase 3"):
            harness.defer({"test_x": 4}, "zzz_one")
        with pytest.raises(ValueError, match="defers test_x to phase 3"):
            harness.defer({"test_x": 4}, "zzz_three")
        assert harness.DEFERRED["zzz_one"] == {"test_x": 3}  # the refusal wrote nothing,
        assert "zzz_three" not in harness.DEFERRED  # not even an empty bucket for the newcomer
    finally:
        for key in ("zzz_one", "zzz_two", "zzz_three"):
            harness.DEFERRED.pop(key, None)


def test_defer_needs_the_declaring_module() -> None:
    """A declaration with no module would register globally and bind every contract, which is the
    shape this replaces."""
    with pytest.raises(ValueError, match="needs the declaring module"):
        harness.defer({"test_x": 3}, "")


def test_a_needs_library_skip_passes_only_while_the_library_is_missing(
    pytester: pytest.Pytester,
) -> None:
    """M08 section 6: a ``NEEDS_LIBRARY`` name skips ``needs_library`` until
    ``oaf_kernel.expressions`` exists; the reason excuses no other test."""
    result = _audit_run(
        pytester,
        """
        h.expression_library_available = lambda: False
        import oaf_kernel.testing.plugin as plugin
        plugin.expression_library_available = lambda: False

        @h.register_suite
        class MxxAudit(h.ContractSuite):
            def test_db(self, harness): ...
            def test_evaluates(self, harness): ...
            def test_other(self, harness):
                pytest.skip("needs_library")

        h.NEEDS_LIBRARY["MxxAudit"] = frozenset({"test_evaluates"})

        class TestRun(MxxAudit): ...
        """,
    )
    result.assert_outcomes(skipped=2, failed=1)
    result.stdout.fnmatch_lines(["*test_other*unauthorised skip*needs_library*"])


def test_a_needs_library_skip_fails_once_the_library_exists(pytester: pytest.Pytester) -> None:
    result = _audit_run(
        pytester,
        """
        h.expression_library_available = lambda: True
        import oaf_kernel.testing.plugin as plugin
        plugin.expression_library_available = lambda: True

        @h.register_suite
        class MxxAudit(h.ContractSuite):
            def test_db(self, harness): ...
            def test_evaluates(self, harness):
                pytest.skip("needs_library")

        h.NEEDS_LIBRARY["MxxAudit"] = frozenset({"test_evaluates"})

        class TestRun(MxxAudit): ...
        """,
    )
    result.assert_outcomes(skipped=1, failed=1)
    result.stdout.fnmatch_lines(["*test_evaluates*unauthorised skip*"])


def test_needs_library_names_must_be_suite_tests(pytester: pytest.Pytester) -> None:
    result = _audit_run(
        pytester,
        """
        @h.register_suite
        class MxxAudit(h.ContractSuite):
            def test_db(self, harness): ...

        h.NEEDS_LIBRARY["MxxAudit"] = frozenset({"test_misspelt"})

        class TestRun(MxxAudit): ...
        """,
    )
    assert result.ret != 0
    result.stderr.fnmatch_lines(["*NEEDS_LIBRARY*test_misspelt*"])
