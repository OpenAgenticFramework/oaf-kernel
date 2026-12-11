# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf_kernel.internal`` must not import the database or the HTTP server to be imported.

Every ``oaf_kernel.contracts`` module imports ``oaf_kernel.internal.contract``, which runs this
package's ``__init__``. When that eagerly re-exported ``http``, ``idempotency`` and ``identity``,
a process that only wanted a contract declaration imported SQLAlchemy as well. An engine box is
one of those processes and it runs with no network at all, so the cost bought it nothing
(oaf-kernel#35).

These run in a fresh interpreter: once a test has imported SQLAlchemy for its own reasons,
``sys.modules`` can no longer answer the question.
"""

import subprocess
import sys

CONTRACT_IMPORTS = (
    "import oaf_kernel.internal",
    "import oaf_kernel.contracts.m07_engines",
    "from oaf_kernel.internal import contract",
)


def _loaded(statement: str, module: str) -> bool:
    """Whether importing ``statement`` leaves ``module`` in ``sys.modules``."""
    out = subprocess.run(
        [sys.executable, "-I", "-c", f"import sys; {statement}; print({module!r} in sys.modules)"],
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip() == "True"


def test_the_instrument_can_see_a_module_that_is_loaded() -> None:
    """The control: it reports True for something the statement really does import."""
    assert _loaded("import sqlalchemy", "sqlalchemy") is True


def test_a_contract_import_does_not_pull_in_sqlalchemy() -> None:
    for statement in CONTRACT_IMPORTS:
        assert _loaded(statement, "sqlalchemy") is False, statement


def test_the_lazy_names_are_the_same_objects_as_a_direct_import() -> None:
    from oaf_kernel import internal
    from oaf_kernel.internal import http, idempotency, identity

    assert internal.mount_internal is http.mount_internal
    assert internal.current_connection is http.current_connection
    assert internal.TENANT_POLICY is idempotency.TENANT_POLICY
    assert internal.current_service is identity.current_service


def test_every_name_in_all_can_be_reached() -> None:
    from oaf_kernel import internal

    for name in internal.__all__:
        assert getattr(internal, name) is not None or name in internal.__all__


def test_an_unknown_name_still_raises_attribute_error() -> None:
    from oaf_kernel import internal

    try:
        getattr(internal, "no_such_name")  # noqa: B009 - the point is the attribute lookup
    except AttributeError as exc:
        assert "no_such_name" in str(exc)
    else:
        raise AssertionError("an unknown attribute did not raise")
