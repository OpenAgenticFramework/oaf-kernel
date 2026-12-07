# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Controls for the M02 suite assertion that no correct implementation could satisfy.

The operator-isolation test used to demand **zero** visible ``m02_tenancy.tenants`` rows. A correct
implementation shows an operator the workspace it is signed in to, so the demand was wrong — but
"one row" is the wrong replacement, because one row is also what an implementation shows that hides
the operator's own row and exposes somebody else's. **Zero is not impossible either**: an
implementation that hid the own row would read zero, and that is a defect this must catch rather
than a state to permit.

So the suite asserts the **set of ids**: exactly ``op.tenant_id``, with the id ``seed_tenant``
returned absent. This file is what keeps that honest, by driving the suite method against a stub
whose visibility is chosen — including the three wrong worlds a count or a name could not tell from
the right one. **An isolation test that only ever sees one row is indistinguishable from one that
cannot see.**

``tests/testing/test_harness.py`` drives example suites the same way.
"""

from typing import Any

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.testing.m02_tenancy import M02TenancySuite

OPERATOR_COLUMNS = {"id", "name", "kind", "state", "created_at"}
# The operator's own workspace, and the one the test seeds beside it. Written out here so the
# controls below say which world they are describing rather than deriving it from the assertion.
OWN = "ten_operator"
SEEDED = "ten_seeded_work"
ANOTHER = "ten_somebody_else"
# The four tables an operator must not see at all, and the one it must see exactly its own row of.
WALLED = (
    "m02_tenancy.support_grants",
    "m02_tenancy.delegations",
    "m02_tenancy.exports",
    "m02_tenancy.outbox",
)
TENANTS = "m02_tenancy.tenants"


def _ctx(tenant: str) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind="user", id="usr_operator"),
        credential="session",
        credential_hash=SecretStr("fe" * 32),
        source="ui",
        request_id="req_control",
    )


class StubRealHarness:
    """Only the steps that one suite method calls, with the row counts as knobs.

    It is deliberately not a fake M02: a fake would answer from behaviour, and the point here is to
    choose the answers — including the wrong ones — so that the suite's own sensitivity is what is
    being measured rather than any implementation's correctness.
    """

    kind = "real"

    def __init__(self, *, visible: set[str] | None = None, **rows: int) -> None:
        self.rows: dict[str, int] = {t: 0 for t in WALLED}
        self.rows.update(rows)
        # The operator's own workspace and nothing else, unless a control says otherwise.
        self.visible = {OWN} if visible is None else visible
        self.seeded: list[str] = []

    async def operator(self) -> TenantContext:
        return _ctx("ten_operator")

    async def seed_tenant(self, name: str) -> str:
        self.seeded.append(name)
        return SEEDED

    async def definer_columns(self, ctx: TenantContext, call: str) -> set[str]:
        return set(OPERATOR_COLUMNS)

    async def visible_rows(self, ctx: TenantContext, table: str) -> int:
        return self.rows[table]

    async def visible_tenant_ids(self, ctx: TenantContext) -> set[str]:
        return set(self.visible)


async def _run(harness: StubRealHarness) -> None:
    suite: Any = M02TenancySuite()
    await suite.test_operator_cannot_read_workspace_data_through_lifecycle_definers(harness)


async def test_the_operator_row_count_passes_when_it_sees_only_its_own() -> None:
    """The world the assertion describes: one tenants row, nothing in the four walled tables."""
    harness = StubRealHarness()
    await _run(harness)
    assert harness.seeded == ["Work"], "the seeded tenant is what a leak would make visible"


@pytest.mark.parametrize(
    ("world", "visible"),
    [
        ("the seeded workspace read alongside its own", {OWN, SEEDED}),
        ("the seeded workspace instead of its own", {SEEDED}),
        ("somebody else's workspace instead of its own", {ANOTHER}),
        ("nothing at all, its own row hidden", set[str]()),
    ],
)
async def test_the_operator_assertion_rejects_every_wrong_world(
    world: str, visible: set[str]
) -> None:
    """Four worlds, and a count or a name would miss three of them.

    The first is the leak the old ``== 0`` could not tell from the operator's own row. The second
    and third read **one** row, the same number as the correct world, so any count passes them —
    and the third carries a workspace the test never seeds, which is why the assertion compares
    against ``op.tenant_id`` rather than against the absence of the seeded id alone. The fourth is
    the operator's own row hidden, which "at least one" would permit.

    Session admission excludes none of them: ``get_tenant_state`` is a definer, so it establishes
    that the own row exists and says nothing about this scoped read seeing it.
    """
    with pytest.raises(AssertionError):
        await _run(StubRealHarness(visible=visible))


@pytest.mark.parametrize("table", WALLED)
async def test_the_four_walled_tables_still_bite(table: str) -> None:
    """The other half: narrowing the tenants claim must not have loosened the rest.

    One row in any of these four is a leak with no innocent reading — an operator owns no support
    grant, delegation, export or outbox row — so each still asserts zero, and each is checked here
    rather than trusted to the loop that reads them.
    """
    with pytest.raises(AssertionError):
        await _run(StubRealHarness(**{table: 1}))
