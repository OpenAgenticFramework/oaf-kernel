# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M02 contract suite (contract section 7) and the driver every implementation supplies.

``M02TenancySuite`` holds the phase 1 tests by their exact names. ``M02Harness`` is the driver:
``tenancy`` is the module itself (``Tenants``, ``PublisherAccess``, ``SupportGrants`` and
``TenantExports``), ``vault`` is M3 as the same process holds it, and the other steps seed tenants,
mint credentials through M1, and read what a test needs to see (the audit streams, the outbox, a
tenant's key versions, the deletion steps). ``M02RealHarness`` adds the steps only a real
implementation has (roles, definers, other transactions); those tests are ``REAL_ONLY``. The fake
supplies a driver over ``FakeTenancy`` (``tests/contract/test_m02_fake.py``).

Fixed choices this suite pins, where the contract leaves the shape to the implementation:

* a credential kind an operation does not admit is ``auth.credential_kind_not_accepted``;
* a non-operator on an operator operation gets M1's ``auth.operator_required`` (raised by
  ``M01.require_operator``; ruled 2026-10-31, OpenAgenticFramework#130);
* a publisher operation naming a tenant that is not its child (its own tenant included) is
  ``tenant.not_parent``, except ``delete_buyer_tenant``, whose section 2 errors are
  ``tenant.not_found`` and ``tenant.invalid_state``;
* the deletion steps are named, in the contract's order, ``DELETION_STEPS``.

``IDENTITY_REFUSALS`` is this suite's copy of the mapping behind the contract's section 3 rule
*Identity refusals: one code for "not yours" and "no such id"*: the **one** code each id-taking
operation answers for an id that names nothing, a malformed id, another workspace's object, and the
caller's own id where that case arises. The contract states the mapping in its section 2 operation
table and its HTTP table; this is a copy of those, kept in step by hand, and the one place in this
suite each row's code and status are written.

Each mapped operation has its own test, ``test_identity_refusal_<operation>``, with only the setup
that operation needs, so an implementation that has not built one operation yet (exports, say) can
still run the others. They are not run against a real implementation until it names them:
``oaf-api`` turns them on by adding the names to its ``BUILT`` allowlist.

**What that asks of an implementation, and it is not free.** The malformed case rules out the two
answers an id of the wrong shape otherwise gets for nothing: this kernel's own ``parse_id`` and
``to_uuid`` raise ``request.bad_id`` (400), and a pydantic-validated body field answers
``request.validation`` (422) before a handler runs. The contract is explicit that
``request.bad_id`` is not used on these paths, because a parse failure answered differently is the
same oracle by another route. So every one of these operations catches the parse failure and
answers its own code instead, and the two ids ``issue_delegation_token`` takes are plain strings
rather than validated id fields. A malformed value must also never reach a ``uuid`` parameter,
where Postgres answers ``22P02`` and the caller sees a 500.

Every planted value is a test value, never a real key.
"""

import inspect
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol, Union, get_args, get_origin

from pydantic import BaseModel, SecretStr

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec, BuyerApiKey, Role
from oaf_kernel.contracts.m02_tenancy import (
    PublisherAccess,
    PublisherAction,
    SupportGrant,
    SupportGrants,
    TenantExports,
    Tenants,
    TenantStateName,
)
from oaf_kernel.contracts.m03_vault import Secrets, SecretValue, TenantKeys
from oaf_kernel.errors import ApiError
from oaf_kernel.events import Event
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.harness import (
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    register_suite,
)

__all__ = [
    "DELETION_STEPS",
    "IDENTITY_REFUSALS",
    "IDENTITY_REFUSALS_NOT_SWEPT",
    "MALFORMED_ID",
    "MODULE_PURGE_SCHEMAS",
    "UNKNOWN_IDS",
    "AuditItem",
    "M02Harness",
    "M02RealHarness",
    "M02TenancySuite",
    "Tenancy",
]

# The deletion transaction, in the contract's order (section 2, *The deletion transaction*).
DELETION_STEPS = (
    "state",
    "event",
    "audit",
    "destroy_tenant_keys",
    "enqueue_tenant_purge",
    "revoke_tenant_credentials",
)
# Every module schema with tenant tables, each with its own purge_tenant_rows(uuid), copied from
# the contracts README (after A109); then M1's authority rows, then M2's own rows.
MODULE_PURGE_SCHEMAS = (
    "m01_identity",
    "m03_vault",
    "m04_providers",
    "m05_tools",
    "m06_agents",
    "m08_workflows",
    "m09_orchestrator",
    "m10_runner",
    "m11_triggers",
    "m12_outside_doors",
    "m13_observability",
    "m14_templates",
    "m15_assistant",
    "m18_files",
)
GRACE = timedelta(days=30)  # design 6.2
DELEGATION_LIFETIME = timedelta(minutes=15)  # open question 7
BUYER_FIRST_KEY_LIFETIME = timedelta(days=90)  # the buyer's-first-key ruling, M01's default
LIFECYCLE_FIELDS = {"id", "name", "state", "kind", "is_publisher", "has_parent", "purge_after"}
# The actions the suite authorizes through M1 to show that M2's answer is what M1 enforces.
PROBE_ACTIONS = (
    ActionSpec(name="installation.data.read", min_role="viewer", reads_only=True),
    ActionSpec(name="installation.manage", min_role="viewer"),
    ActionSpec(name="runs.read_outside_installations", min_role="viewer", reads_only=True),
)
PLANT = "sk-PLANT-m02-4b1e9c"

# Contract section 3, *Identity refusals: one code for "not yours" and "no such id"*
# (OpenAgenticFramework#170): operation -> the one (code, status) it answers for **every** way it
# can refuse a target's identity. A list of error codes is a vocabulary; what keeps an operation
# from being an enumeration oracle is the mapping from input to code, and the natural two-code
# mapping — `tenant.not_found` for an id that is not there, the ownership code for one that is —
# *is* the oracle: a publisher may name any id it likes, so the difference tells it which
# workspaces exist. Every entry here is one code, never two.
IDENTITY_REFUSALS: dict[str, tuple[str, int]] = {
    "get_buyer_tenant": ("tenant.not_found", 404),
    "suspend_buyer": ("tenant.not_parent", 403),
    "reactivate_buyer": ("tenant.not_parent", 403),
    "delete_buyer_tenant": ("tenant.not_found", 404),
    "issue_install_delegation": ("tenant.not_parent", 403),
    "issue_delegation_token": ("tenant.no_access", 403),
    "request": ("tenant.not_parent", 403),
    "decide": ("tenant.grant_not_found", 404),
    "revoke": ("tenant.grant_not_found", 404),
    "get_export": ("tenant.export_not_found", 404),
    "record_installation_access": ("tenant.installation_not_allowed", 403),
    "end_installation_access": ("tenant.installation_not_allowed", 403),
}
# The two rows with no suite test, with the reason, so what is **not** measured is written down
# rather than inferred from a missing test. Every other row has exactly one suite test,
# ``test_identity_refusal_<operation>``; the kernel's own tests check that these two and those tests
# account for every row, so a row added to the mapping without a test fails instead of passing
# unnoticed.
#
# Two cases inside a tested row are not driven either, both case 4 (the caller's own) on
# ``issue_delegation_token``, one per id argument:
#
# - ``support_grant_id``: that would be a grant whose buyer is the caller. The harness has no step
#   that seeds a grant, and ``request`` refuses to make one (that is ``request``'s own case 4).
# - ``installation_id``: that would be an installation whose buyer is the caller, a publisher as
#   its own buyer. The state is unrepresentable: every real implementation forbids it (oaf-api's
#   installation, delegation and support-grant tables each carry
#   ``CHECK (tenant_id <> publisher_tenant_id)``), so seeding it fails at setup, before any
#   assertion. A suite test must not require a state the product forbids.
IDENTITY_REFUSALS_NOT_SWEPT: dict[str, str] = {
    "get_buyer_tenant": (
        "a route (`getBuyerTenant`) served by `m02_tenancy.get_buyer_tenant(uuid)`, not a section 2"
        " method, so it is not on `harness.tenancy`. The kernel drives it against the fake"
        " directly, which means this one row is measured against the fake and not against a real"
        " implementation; a harness step for the route would close that"
    ),
    "record_installation_access": (
        "an installation id it has never seen is the install itself and succeeds, so there is no"
        " pair of refusals to compare and the sweep's question does not apply. It is not thereby"
        " free of the oracle: refused-versus-succeeded still separates an id bound to another"
        " buyer-and-publisher pair from one bound to nothing. The ids are uuid7 and the contract"
        " has this called in-process rather than over a route (section 3's table: `— (in-process,"
        " M14)`), so it is not reachable enumeration — but this sweep does not cover it and"
        " should not be read as saying it does"
    ),
}
# Case 1 of the four: well-formed ids that name nothing. Planted rather than generated, so the
# four cases are the same four on every run.
UNKNOWN_IDS: dict[str, str] = {
    "ten": "ten_0192f0aa4c3b7d6e8f9a0b1c2d3e4f51",
    "sgr": "sgr_0192f0aa4c3b7d6e8f9a0b1c2d3e4f52",
    "exp": "exp_0192f0aa4c3b7d6e8f9a0b1c2d3e4f53",
    "inst": "inst_0192f0aa4c3b7d6e8f9a0b1c2d3e4f54",
}
# Case 2: not an id at all. Refused with the operation's one code, before any lookup — a parse
# failure answered differently (`request.bad_id`, say) is the same oracle by another route.
MALFORMED_ID = "not-an-id"


class Tenancy(Tenants, PublisherAccess, SupportGrants, TenantExports, Protocol):
    """M2 as ``oaf-api`` holds it in process."""


class Vault(Secrets, TenantKeys, Protocol):
    """M3 as ``oaf-api`` holds it in process (only what this suite touches)."""


@dataclass(frozen=True)
class AuditItem:
    """One entry of any audit stream (M13's tenant logs and the installation stream)."""

    scope: Literal["tenant", "installation"]
    tenant_id: str | None
    action: str
    target_id: str | None
    text: str  # the whole entry as stored, for "never in clear" checks


class M02Harness(ContractHarness, Protocol):
    """The steps ``M02TenancySuite`` drives."""

    tenancy: Tenancy
    vault: Vault

    def now(self) -> datetime:
        """The clock the implementation's own timestamps come from, and no other.

        Every expiry the suite asserts against (``expires_at``, ``purge_after``) is stamped by the
        implementation, so a comparison with ``now()`` is only sound when ``now()`` reads **that**
        clock. A real implementation that computes its timestamps in SQL from the database's
        ``now()`` must therefore return the **database** clock here, not the test process's. The
        two agree on some hosts and not on others (a database in a Docker Desktop VM was measured
        44 ms ahead of the host's Python clock), and on a skewed host no bracketing of the Python
        clock around the call can contain the stamped value, at any interval.

        The fake's clock is both the stamp and the reading, so it satisfies this by construction.
        Do not satisfy it with a tolerance: that hides the skew rather than removing it.
        """
        ...

    # seeding (contract section 6) and control
    async def seed_tenant(
        self,
        name: str,
        *,
        kind: Literal["standard", "buyer"] = "standard",
        parent: str | None = None,
        is_publisher: bool = False,
        state: TenantStateName = "active",
    ) -> str:
        """A tenant with its key; its id."""
        ...

    async def seed_installation(self, buyer: str, publisher: str) -> str: ...

    async def suspend(self, tenant: str, by: Literal["operator", "publisher"]) -> None: ...

    async def user(self) -> str:
        """A new user who can sign in; their id."""
        ...

    async def member(self, tenant: str, role: Role, *, user: str | None = None) -> TenantContext:
        """Make ``user`` (or a new user) a member of ``tenant``; a live session of theirs there."""
        ...

    async def session(self, user: str, tenant: str) -> TenantContext: ...

    async def owners(self, tenant: str) -> list[str]:
        """User ids of the tenant's owner memberships."""
        ...

    async def operator(self) -> TenantContext:
        """A session of the installation operator, second factor just given."""
        ...

    async def bearer(self, kind: CredentialKind, tenant: str) -> SecretStr: ...

    async def resolve(self, value: SecretStr) -> TenantContext:
        """M1's resolver: the context behind a bearer value, or its ``ApiError``."""
        ...

    async def restore_session(self, user: str, tenant: str) -> TenantContext:
        """The owner signs in and calls ``createRestoreSession`` for the deleted tenant."""
        ...

    async def rotate_key(self, ctx: TenantContext) -> SecretStr:
        """M01 ``rotateCurrentApiKey`` under the key's own credential; the new value."""
        ...

    async def declare_actions(self, specs: Sequence[ActionSpec]) -> None: ...

    async def authorize(self, ctx: TenantContext, action: str) -> None: ...

    async def plant_next_tenant_id(self, tenant_id: str) -> None:
        """The id the next tenant creation generates (a test seam over the id generator)."""
        ...

    async def fail_step(self, step: str) -> None:
        """Make the next deletion fail at ``step`` (one of ``DELETION_STEPS``)."""
        ...

    async def advance(self, delta: timedelta) -> None:
        """Move the clock ``now()`` reads forward by ``delta``.

        It moves **the same clock** ``now()`` names and the implementation stamps from, so that a
        value stamped before the call and a ``now()`` read after it differ by ``delta`` plus the
        real time between them. An implementation whose ``now()`` is the database clock cannot
        satisfy this by back-dating stored rows; how it controls that clock is its own to decide.
        """
        ...

    async def run_grace_end(self) -> None: ...

    async def run_key_worker(self) -> int: ...

    # observation
    async def events(self) -> list[Event]: ...

    async def audit(self) -> list[AuditItem]: ...

    async def tombstoned(self, tenant: str) -> bool: ...

    async def deletion_steps(self, tenant: str) -> list[str]:
        """The deletion steps that ran for ``tenant``, in order, named as ``DELETION_STEPS``."""
        ...

    async def purge_steps(self, tenant: str) -> list[str]:
        """The grace-end purge steps for ``tenant``, in order: each module schema purged, then
        ``oaf`` (the authority rows), then ``m02_tenancy`` (the tenant row)."""
        ...

    async def tenant_row_exists(self, tenant: str) -> bool: ...

    async def key_versions(self, tenant: str) -> list[int]: ...

    async def secret_stored(self, tenant: str, secret_id: str) -> bool: ...

    async def live_credentials(self, tenant: str) -> int: ...

    # phase 2: M11 consumes M2's lifecycle events (section 4)

    async def seed_trigger(self, tenant: str) -> str:
        """An enabled trigger in ``tenant``, created by its admin through M11; its id."""
        ...

    async def enabled_triggers(self, tenant: str) -> list[str]:
        """The ids of ``tenant``'s triggers M11 reports enabled, once M11's consumer has read
        every M2 lifecycle event written so far."""
        ...

    async def create_row(self, tenant: str) -> str:
        """The ``create`` lifecycle row written when ``tenant`` was created."""
        ...

    async def plant_create_row(
        self,
        tenant: str,
        owner_user: str,
        *,
        op: Literal["create", "delete"] = "create",
        earlier_transaction: bool = False,
    ) -> str:
        """An ``oaf.lifecycle_ops`` row by ``signup`` naming ``tenant`` and ``owner_user``, in the
        transaction the next ``create_owner_membership`` runs in (or one already committed)."""
        ...

    async def create_owner_membership(self, lifecycle_id: str) -> None:
        """``oaf.create_owner_membership(uuid)`` called with that row, as ``oaf_tenancy``."""
        ...

    async def email_of(self, user: str) -> str: ...

    async def sent_emails(self, template: str) -> list[str]:
        """Recipients of the emails M13 queued with that template, oldest first."""
        ...

    async def mint_buyer_key(self, ctx: TenantContext, lifecycle_id: str) -> BuyerApiKey:
        """M01 ``mint_buyer_api_key`` (``oaf.mint_buyer_api_key``) called directly."""
        ...

    async def lifecycle_definer_refusals(
        self, ctx: TenantContext, target: str
    ) -> dict[str, str | None]:
        """Write a ``delete`` lifecycle row for ``target`` in a transaction under ``ctx`` and call
        each ``…_for`` definer with it: definer -> the refusal code, or None when it ran."""
        ...


class M02RealHarness(M02Harness, Protocol):
    """Steps only a real implementation has; the ``REAL_ONLY`` tests use them."""

    async def definer_refused(self, ctx: TenantContext, call: str) -> bool:
        """Call one ``m02_tenancy`` definer (``call`` is a SQL call) under ``ctx``'s credential;
        True when the definer's own check refused it."""
        ...

    async def lifecycle_row_committed_earlier(self, ctx: TenantContext, target: str) -> str: ...

    async def call_for_definer(
        self, ctx: TenantContext, definer: str, lifecycle_id: str
    ) -> str | None: ...

    async def definer_columns(self, ctx: TenantContext, call: str) -> set[str]: ...

    async def visible_rows(self, ctx: TenantContext, table: str) -> int: ...

    async def visible_tenant_ids(self, ctx: TenantContext) -> set[str]:
        """The tenant id of every ``m02_tenancy.tenants`` row ``ctx``'s credential can read.

        **Ids, not names, and not a count**, because the question is *whose* rows — and the only
        identity the caller independently holds is ``ctx.tenant_id``. A count cannot answer it at
        all: one row is what a correct implementation shows an operator and also what one shows that
        hides the operator's own row and exposes another workspace's. Names do not answer it either,
        unless the test already knows the operator's own workspace name, which it does not.

        Nothing here assumes the own row is visible. ``get_tenant_state`` is a definer, so M1
        admitting the session establishes that the row **exists**, never that this scoped read can
        see it — whether it can is part of what the test measures.

        **The ids are in ``ctx.tenant_id``'s own form**, the prefixed one, not the database's raw
        ``uuid``: the test compares the two directly, so a runner reading the column answers with
        ``from_uuid(row, "ten")``. Measured while implementing this step against a real harness,
        where the column is a ``uuid`` and the comparison would otherwise fail for a formatting
        reason rather than for a leak.
        """
        ...

    async def authority_rows(self, tenant: str) -> dict[str, int]: ...

    async def module_purge_refused(self, schema: str, tenant: str) -> bool: ...

    async def outbox_id(self, tenant: str, type_: str) -> str: ...

    async def lifecycle_event(self, outbox_id: str) -> tuple[str, str]: ...

    async def lifecycle_event_refused(self, outbox_id: str) -> bool: ...

    async def outbox_types(self, tenant: str) -> list[str]: ...

    async def consume_lifecycle_event(self, outbox_id: str) -> tuple[str, str]:
        """One pass of a consumer loop over M2's stream, holding **no credential**: it calls its
        own ``<schema>.on_tenant_lifecycle(uuid)`` definer with that outbox row's id, as
        installation maintenance. The ``(tenant, type)`` the definer applied, read back from the
        consumer's own rows, not from M2's."""
        ...


REAL_ONLY["M02TenancySuite"] = frozenset(
    {
        "test_tenancy_definers_refuse_delegation_run_and_job_at_the_database",
        "test_lifecycle_row_from_another_transaction_refused",
        "test_operator_cannot_read_workspace_data_through_lifecycle_definers",
        "test_grace_end_purge_removes_oaf_authority_rows",
        "test_module_purge_definer_refuses_unclaimed_tenant",
        "test_tenant_lifecycle_event_returns_tenant_and_type_only",
        "test_events_emitted_in_same_transaction",
        # phase 2: a consumer's ``on_tenant_lifecycle`` definer reads M2's row (R38, NI4).
        "test_lifecycle_event_reaches_consumer_through_m2_reader",
    }
)


# --- helpers -------------------------------------------------------------------------------


async def error_code(step: Awaitable[Any]) -> str | None:
    """The ``ApiError`` code a step raised, or ``None`` when it succeeded."""
    try:
        await step
    except ApiError as exc:
        return exc.code
    return None


async def _refusal(step: Awaitable[Any]) -> tuple[str, int] | None:
    """The ``(code, status)`` of the ``ApiError`` a step raised, or ``None`` when it did not."""
    try:
        await step
    except ApiError as exc:
        return exc.code, exc.status
    return None


async def _one_code(
    operation: str,
    argument: str,
    call: Callable[[str], Awaitable[Any]],
    cases: dict[str, str],
) -> None:
    """Call ``operation`` once per identity-refusal case and demand one answer for all of them.

    The assertion is on the **set** of answers, not on each against the expected code one at a
    time: equality with the mapping is only half of it, and a test that checked each case alone
    would read the same whether or not the cases agreed with each other. The message starts with
    the operation and the id argument, then names the cases that answered otherwise, then every
    case's answer, because "a code differs" is not actionable without knowing which input produced
    which — and ``issue_delegation_token`` takes two id arguments that must be told apart.
    """
    expected = IDENTITY_REFUSALS[operation]
    seen = {case: await _refusal(call(value)) for case, value in cases.items()}
    differing = sorted(case for case, answer in seen.items() if answer != expected)
    assert not differing, (
        f"{operation}({argument}): {', '.join(differing)} answered other than {expected};"
        f" every case: {seen}"
    )


async def _tenant_cases(h: M02Harness) -> tuple[TenantContext, dict[str, str]]:
    """A publisher, and the four cases for an id that names a tenant."""
    pub = await _publisher(h, "P1")
    _, rival_buyer = await _rival(h)
    return pub, {
        "names nothing": UNKNOWN_IDS["ten"],
        "malformed": MALFORMED_ID,
        "another publisher's buyer": rival_buyer,
        "the caller's own tenant": pub.tenant_id,
    }


async def _rival(h: M02Harness) -> tuple[TenantContext, str]:
    """Another publisher and its buyer: the owner of every case-3 object."""
    rival = await _publisher(h, "P2")
    return rival, await _buyer(h, rival, "Rival")


async def _grant_cases(h: M02Harness, rival: TenantContext, rival_buyer: str) -> dict[str, str]:
    """Cases 1 to 3 for an id that names a support grant (the rival's grant on its own buyer)."""
    rival_grant = await h.tenancy.request(
        rival, rival_buyer, ["definitions.read"], timedelta(hours=1), "ticket 4712"
    )
    return {
        "names nothing": UNKNOWN_IDS["sgr"],
        "malformed": MALFORMED_ID,
        "another workspace's grant": rival_grant.id,
    }


async def _installation_cases(
    h: M02Harness, rival: TenantContext, rival_buyer: str
) -> dict[str, str]:
    """Cases 1 to 3 for an id that names an installation (the rival's, on its own buyer)."""
    rival_inst = await h.seed_installation(rival_buyer, rival.tenant_id)
    return {
        "names nothing": UNKNOWN_IDS["inst"],
        "malformed": MALFORMED_ID,
        "another workspace's installation": rival_inst,
    }


async def _buyer_admin(h: M02Harness) -> TenantContext:
    """An admin of a buyer under its own publisher: the caller for a buyer-side operation."""
    pub = await _publisher(h, "P1")
    return await h.member(await _buyer(h, pub), "admin")


def _secret() -> SecretValue:
    return SecretValue(kind="api_key", fields={"api_key": SecretStr(PLANT)})


def _shown(obj: object) -> str:
    """Everything a reader of ``obj`` would see: its repr and its JSON form, secrets unopened."""
    if isinstance(obj, BaseModel):
        return repr(obj) + obj.model_dump_json()
    if isinstance(obj, (list, tuple, set, frozenset)):
        return "".join(_shown(o) for o in obj)
    return repr(obj)


def _added(before: list[AuditItem], after: list[AuditItem]) -> list[AuditItem]:
    """The entries in ``after`` that ``before`` did not hold (streams are compared as multisets:
    the harness may list several streams one after another)."""
    left = Counter(before)
    out: list[AuditItem] = []
    for item in after:
        if left[item]:
            left[item] -= 1
        else:
            out.append(item)
    return out


def _literals(tp: Any) -> set[str]:
    if get_origin(tp) is Literal:
        return {str(a) for a in get_args(tp)}
    if get_origin(tp) is Union or type(tp).__name__ == "UnionType":
        return set().union(*(_literals(a) for a in get_args(tp)))
    return set()


async def _publisher(h: M02Harness, name: str = "Pub") -> TenantContext:
    """An owner's session in a new publisher tenant."""
    return await h.member(await h.seed_tenant(name, is_publisher=True), "owner")


async def _buyer(h: M02Harness, pub: TenantContext, name: str = "Acme") -> str:
    return await h.seed_tenant(name, kind="buyer", parent=pub.tenant_id)


async def _delegation(
    h: M02Harness, pub: TenantContext, installation: str, actions: Sequence[str]
) -> tuple[SecretStr, TenantContext]:
    token = await h.tenancy.issue_delegation_token(
        pub, installation_id=installation, actions=actions
    )
    return token.token, await h.resolve(token.token)


async def _grant(
    h: M02Harness, *, hours: int = 24, approve: bool = True
) -> tuple[TenantContext, TenantContext, SupportGrant]:
    """(publisher session, buyer admin session, the grant), approved unless told otherwise."""
    pub = await _publisher(h)
    buyer = await _buyer(h, pub)
    admin = await h.member(buyer, "admin")
    grant = await h.tenancy.request(
        pub, buyer, ["definitions.read"], timedelta(hours=hours), "ticket 4711"
    )
    if approve:
        grant = await h.tenancy.decide(admin, grant.id, True)
    return pub, admin, grant


async def _use_grant(h: M02Harness, pub: TenantContext, grant_id: str) -> str | None:
    """Mint a fresh delegation under the grant and present it: the refusal code, or None."""
    try:
        token = await h.tenancy.issue_delegation_token(
            pub, support_grant_id=grant_id, actions=["definitions.read"]
        )
        await h.resolve(token.token)
    except ApiError as exc:
        return exc.code
    return None


async def _owned(h: M02Harness, name: str = "Home") -> tuple[str, str, TenantContext]:
    """(tenant, owner user, owner session) of a new standard tenant."""
    tenant = await h.seed_tenant(name)
    user = await h.user()
    return tenant, user, await h.member(tenant, "owner", user=user)


async def _state(h: M02Harness, tenant: str) -> str:
    ctx = await h.context(tenant, "job")
    return (await h.tenancy.get_tenant_state(ctx)).state


@register_suite
class M02TenancySuite(ContractSuite):
    # --- creation ---

    async def test_create_buyer_sits_under_its_publisher(self, harness: M02Harness) -> None:
        pub, other = await _publisher(harness, "P1"), await _publisher(harness, "P2")
        out = await harness.tenancy.create_buyer_tenant(pub, "Acme", "en")
        assert (out.tenant.kind, out.tenant.has_parent) == ("buyer", True)
        mine = await harness.tenancy.list_buyer_tenants(pub, PageParams())
        theirs = await harness.tenancy.list_buyer_tenants(other, PageParams())
        assert [t.id for t in mine.items] == [out.tenant.id]
        assert theirs.items == []
        created = [e for e in await harness.events() if e.type == "tenancy.tenant.created"]
        assert [e.payload["parent_id"] for e in created if e.tenant_id == out.tenant.id] == [
            pub.tenant_id
        ]

    async def test_buyer_cannot_create_children(self, harness: M02Harness) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        admin = await harness.member(buyer, "owner")
        assert await error_code(harness.tenancy.create_buyer_tenant(admin, "Sub", "en")) == (
            "tenant.buyer_cannot_have_children"
        )
        assert (await harness.tenancy.create_buyer_tenant(pub, "Sub", "en")).tenant.has_parent

    async def test_create_buyer_takes_no_tenant_from_input(self, harness: M02Harness) -> None:
        params = list(inspect.signature(harness.tenancy.create_buyer_tenant).parameters)
        assert params == ["ctx", "name", "language"]
        pub, other = await _publisher(harness, "P1"), await _publisher(harness, "P2")
        out = await harness.tenancy.create_buyer_tenant(pub, other.tenant_id, "en")
        assert [
            t.id for t in (await harness.tenancy.list_buyer_tenants(pub, PageParams())).items
        ] == [out.tenant.id]
        assert (await harness.tenancy.list_buyer_tenants(other, PageParams())).items == []

    async def test_create_tenant_refuses_tombstoned_id(self, harness: M02Harness) -> None:
        tenant, _, owner = await _owned(harness, "Gone")
        await harness.tenancy.delete_current_tenant(owner, "Gone")
        await harness.advance(GRACE)
        await harness.run_grace_end()
        assert not await harness.tenant_row_exists(tenant) and await harness.tombstoned(tenant)
        user = await harness.user()
        await harness.plant_next_tenant_id(tenant)
        assert await error_code(harness.tenancy.create_personal_tenant("New", "en", user)) == (
            "tenant.id_tombstoned"
        )
        fresh = "ten_0192f0aa4c3b7d6e8f9a0b1c2d3e4f50"
        await harness.plant_next_tenant_id(fresh)
        assert (await harness.tenancy.create_personal_tenant("New", "en", user)).id == fresh

    async def test_tenant_sees_only_its_own_row(self, harness: M02Harness) -> None:
        a, b = await harness.seed_tenant("Alpha"), await harness.seed_tenant("Beta")
        for tenant, name in ((a, "Alpha"), (b, "Beta")):
            for kind in ("session", "api_key", "run", "job"):
                ctx = await harness.context(tenant, kind, "viewer")
                state = await harness.tenancy.get_tenant_state(ctx)
                assert (state.id, state.name) == (tenant, name), kind

    # --- publisher access ---

    async def test_publisher_without_grant_is_refused_and_audited(
        self, harness: M02Harness
    ) -> None:
        await harness.declare_actions(PROBE_ACTIONS)
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        inst = await harness.seed_installation(buyer, pub.tenant_id)
        _, dctx = await _delegation(harness, pub, inst, ["installation.data.read"])
        await harness.authorize(dctx, "installation.data.read")  # its installation: allowed
        before = await harness.audit()
        decision = await harness.tenancy.may_publisher(dctx, "runs.read_outside_installations")
        assert (decision.allowed, decision.basis) == (False, "none")
        assert await error_code(harness.authorize(dctx, "runs.read_outside_installations")) == (
            "auth.forbidden"
        )
        added = _added(before, await harness.audit())
        assert [a for a in added if a.tenant_id == buyer and a.scope == "tenant"]

    async def test_installation_access_covers_that_installation_only(
        self, harness: M02Harness
    ) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        i1 = await harness.seed_installation(buyer, pub.tenant_id)
        i2 = await harness.seed_installation(buyer, pub.tenant_id)
        _, dctx = await _delegation(harness, pub, i1, ["installation.data.read"])
        ask = harness.tenancy.may_publisher
        allowed = await ask(dctx, "installation.data.read", i1)
        assert (allowed.allowed, allowed.basis) == (True, "installation")
        assert not (await ask(dctx, "installation.data.read", i2)).allowed
        assert not (await ask(dctx, "installation.data.read", None)).allowed

    async def test_installation_access_ends_at_uninstall(self, harness: M02Harness) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        admin = await harness.member(buyer, "admin")
        inst = await harness.seed_installation(buyer, pub.tenant_id)
        token, dctx = await _delegation(harness, pub, inst, ["installation.manage"])
        assert (await harness.tenancy.may_publisher(dctx, "installation.manage", inst)).allowed
        await harness.tenancy.end_installation_access(admin, inst)
        issue = harness.tenancy.issue_delegation_token(
            pub, installation_id=inst, actions=["installation.manage"]
        )
        assert await error_code(issue) == "tenant.no_access"
        assert await error_code(harness.resolve(token)) == "auth.unauthenticated"

    async def test_installation_access_never_reaches_secrets(self, harness: M02Harness) -> None:
        actions = _literals(PublisherAction)
        assert len(actions) == 11  # the whole union was read
        assert not {a for a in actions if a.split(".")[0] in {"secret", "secrets", "vault"}}
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        admin = await harness.member(buyer, "admin")
        inst = await harness.seed_installation(buyer, pub.tenant_id)
        issue = harness.tenancy.issue_delegation_token(
            pub, installation_id=inst, actions=["secret.use"]
        )
        assert await error_code(issue) == "tenant.action_not_allowed"
        await harness.vault.create_secret(admin, "k", _secret())  # the buyer's own admin may
        _, dctx = await _delegation(
            harness, pub, inst, ["installation.manage", "installation.data.read"]
        )
        assert await error_code(harness.vault.create_secret(dctx, "k2", _secret())) is not None
        assert await error_code(harness.vault.list_secrets(dctx, PageParams())) is not None

    async def test_support_grant_needs_buyer_admin_approval(self, harness: M02Harness) -> None:
        pub, admin, grant = await _grant(harness, approve=False)
        assert await _use_grant(harness, pub, grant.id) == "tenant.grant_not_active"
        builder = await harness.member(admin.tenant_id, "builder")
        assert await error_code(harness.tenancy.decide(builder, grant.id, True)) == (
            "auth.forbidden"
        )
        listed = await harness.tenancy.list_for_buyer(admin, PageParams())
        assert [(g.id, g.state) for g in listed.items] == [(grant.id, "requested")]
        # the listing (with each grant's reason) is admin+ too (section 3, listSupportGrants)
        assert await error_code(harness.tenancy.list_for_buyer(builder, PageParams())) == (
            "auth.forbidden"
        )
        assert (await harness.tenancy.decide(admin, grant.id, True)).state == "approved"
        assert await _use_grant(harness, pub, grant.id) is None
        # a request mails the buyer's owners and admins (M13), never its builders or the publisher
        owner = await harness.member(admin.tenant_id, "owner")
        before = await harness.sent_emails("support_grant_requested")
        await harness.tenancy.request(
            pub, admin.tenant_id, ["definitions.read"], timedelta(hours=1), "ticket 4712"
        )
        added = (await harness.sent_emails("support_grant_requested"))[len(before) :]
        expected = [await harness.email_of(m.actor.id) for m in (admin, owner)]
        assert sorted(added) == sorted(expected)

    async def test_support_grant_expires_at_its_time(self, harness: M02Harness) -> None:
        pub, _, grant = await _grant(harness, hours=24)
        assert grant.expires_at == harness.now() + timedelta(hours=24)
        await harness.advance(timedelta(hours=24) - timedelta(seconds=1))
        pub = await harness.session(pub.actor.id, pub.tenant_id)  # the old one has expired
        held = await harness.tenancy.issue_delegation_token(
            pub, support_grant_id=grant.id, actions=["definitions.read"]
        )
        assert (await harness.resolve(held.token)).tenant_id == held.buyer_id
        await harness.advance(timedelta(seconds=1))  # exactly expires_at
        assert await _use_grant(harness, pub, grant.id) == "tenant.grant_not_active"
        assert await error_code(harness.resolve(held.token)) == "auth.unauthenticated"

    async def test_support_grant_revocation_is_immediate(self, harness: M02Harness) -> None:
        pub, admin, grant = await _grant(harness)
        token = await harness.tenancy.issue_delegation_token(
            pub, support_grant_id=grant.id, actions=["definitions.read"]
        )
        assert (await harness.resolve(token.token)).tenant_id == admin.tenant_id
        assert (await harness.tenancy.revoke(admin, grant.id)).state == "revoked"
        assert await error_code(harness.resolve(token.token)) == "auth.unauthenticated"
        assert await _use_grant(harness, pub, grant.id) == "tenant.grant_not_active"

    async def test_publisher_cannot_approve_its_own_grant(self, harness: M02Harness) -> None:
        pub, admin, grant = await _grant(harness, approve=False)
        inst = await harness.seed_installation(admin.tenant_id, pub.tenant_id)
        _, dctx = await _delegation(harness, pub, inst, ["installation.manage"])
        assert dctx.tenant_id == admin.tenant_id  # the publisher, acting in the buyer
        assert await error_code(harness.tenancy.decide(dctx, grant.id, True)) == (
            "auth.credential_kind_not_accepted"
        )
        listed = await harness.tenancy.list_for_buyer(admin, PageParams())
        assert [g.state for g in listed.items] == ["requested"]
        assert (await harness.tenancy.decide(admin, grant.id, True)).state == "approved"

    async def test_delegation_token_bound_to_one_buyer(self, harness: M02Harness) -> None:
        pub = await _publisher(harness)
        buyer, other = await _buyer(harness, pub, "B1"), await _buyer(harness, pub, "B2")
        inst = await harness.seed_installation(buyer, pub.tenant_id)
        other_inst = await harness.seed_installation(other, pub.tenant_id)
        _, dctx = await _delegation(harness, pub, inst, ["installation.data.read"])
        assert dctx.tenant_id == buyer
        assert (await harness.tenancy.get_tenant_state(dctx)).id == buyer
        assert not (
            await harness.tenancy.may_publisher(dctx, "installation.data.read", other_inst)
        ).allowed
        assert await error_code(harness.tenancy.list_buyer_tenants(dctx, PageParams())) == (
            "auth.credential_kind_not_accepted"
        )
        assert len((await harness.tenancy.list_buyer_tenants(pub, PageParams())).items) == 2

    async def test_delegation_token_actions_are_enforced(self, harness: M02Harness) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        inst = await harness.seed_installation(buyer, pub.tenant_id)
        _, dctx = await _delegation(harness, pub, inst, ["installation.data.read"])
        assert await harness.tenancy.delegation_actions(dctx) == frozenset(
            {"installation.data.read"}
        )
        assert (await harness.tenancy.may_publisher(dctx, "installation.data.read", inst)).allowed
        assert not (await harness.tenancy.may_publisher(dctx, "installation.manage", inst)).allowed
        for actions in (["buyer.delete"], ["definitions.read"]):
            issue = harness.tenancy.issue_delegation_token(
                pub, installation_id=inst, actions=actions
            )
            assert await error_code(issue) == "tenant.action_not_allowed", actions
        # Two delegations of one installation each keep their own actions, through M1 as well.
        await harness.declare_actions(PROBE_ACTIONS)
        _, manage = await _delegation(harness, pub, inst, ["installation.manage"])
        await harness.authorize(dctx, "installation.data.read")
        assert await error_code(harness.authorize(dctx, "installation.manage")) == (
            "auth.forbidden"
        )
        await harness.authorize(manage, "installation.manage")
        assert await error_code(harness.authorize(manage, "installation.data.read")) == (
            "auth.forbidden"
        )
        assert await harness.tenancy.delegation_actions(manage) == frozenset(
            {"installation.manage"}
        )

    async def test_delegation_token_shown_once(self, harness: M02Harness) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        inst = await harness.seed_installation(buyer, pub.tenant_id)
        issued = await harness.tenancy.issue_delegation_token(
            pub, installation_id=inst, actions=["installation.manage"]
        )
        value = issued.token.get_secret_value()
        dctx = await harness.resolve(issued.token)
        assert value not in _shown(issued)  # the token is a SecretStr: masked in repr and JSON
        reads: list[object] = [
            await harness.tenancy.get_tenant_state(dctx),
            await harness.tenancy.list_buyer_tenants(pub, PageParams()),
            await harness.tenancy.list_for_publisher(pub, PageParams()),
            await harness.tenancy.may_publisher(dctx, "installation.manage", inst),
            await harness.tenancy.delegation_actions(dctx),
            await harness.events(),
            [a.text for a in await harness.audit()],
        ]
        assert [r for r in reads if value in _shown(r)] == []
        again = await harness.tenancy.issue_delegation_token(
            pub, installation_id=inst, actions=["installation.manage"]
        )
        assert again.token.get_secret_value() != value

    # --- suspension ---

    async def test_suspension_stops_every_token_kind(self, harness: M02Harness) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        owner = await harness.member(buyer, "owner")
        inst = await harness.seed_installation(buyer, pub.tenant_id)
        token, _ = await _delegation(harness, pub, inst, ["installation.manage"])
        api_key, run = await harness.bearer("api_key", buyer), await harness.bearer("run", buyer)
        for value in (api_key, run, token):
            assert (await harness.resolve(value)).tenant_id == buyer
        await harness.tenancy.suspend_buyer(pub, buyer, "unpaid")
        for value in (api_key, run, token):
            assert await error_code(harness.resolve(value)) == "tenant.suspended"
        assert (await harness.tenancy.get_tenant_state(owner)).state == "suspended"
        assert (await harness.tenancy.start_export(owner)).state == "queued"

    async def test_suspended_tenant_refuses_changes(self, harness: M02Harness) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        inst = await harness.seed_installation(buyer, pub.tenant_id)
        await harness.suspend(pub.tenant_id, "operator")
        assert await error_code(harness.tenancy.create_buyer_tenant(pub, "New", "en")) == (
            "tenant.suspended"
        )
        issue = harness.tenancy.issue_delegation_token(
            pub, installation_id=inst, actions=["installation.manage"]
        )
        assert await error_code(issue) == "tenant.suspended"
        assert await error_code(harness.tenancy.suspend_buyer(pub, buyer, None)) == (
            "tenant.suspended"
        )
        assert (await harness.tenancy.get_tenant_state(pub)).state == "suspended"  # reads work
        await harness.tenancy.reactivate_as_operator(await harness.operator(), pub.tenant_id)
        assert (await harness.tenancy.create_buyer_tenant(pub, "New", "en")).tenant.has_parent
        # the buyer's side: its owner cannot change access while the buyer is suspended
        owner = await harness.member(buyer, "owner")
        grant = await harness.tenancy.request(
            pub, buyer, ["definitions.read"], timedelta(hours=1), "ticket 4711"
        )
        await harness.tenancy.suspend_buyer(pub, buyer, None)
        assert await error_code(harness.tenancy.revoke(owner, grant.id)) == "tenant.suspended"
        assert await error_code(harness.tenancy.end_installation_access(owner, inst)) == (
            "tenant.suspended"
        )
        await harness.tenancy.reactivate_buyer(pub, buyer)
        assert (await harness.tenancy.revoke(owner, grant.id)).state == "revoked"
        await harness.tenancy.end_installation_access(owner, inst)

    async def test_reactivation_by_operator_or_publisher_only(self, harness: M02Harness) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        admin = await harness.member(buyer, "owner")
        await harness.tenancy.suspend_buyer(pub, buyer, None)
        assert await error_code(harness.tenancy.reactivate_buyer(admin, buyer)) is not None
        assert await error_code(harness.tenancy.reactivate_as_operator(admin, buyer)) is not None
        assert await _state(harness, buyer) == "suspended"
        assert (await harness.tenancy.reactivate_buyer(pub, buyer)).state == "active"
        op = await harness.operator()
        await harness.tenancy.suspend_as_operator(op, buyer, None)
        assert (await harness.tenancy.reactivate_as_operator(op, buyer)).state == "active"

    async def test_publisher_cannot_reactivate_operator_suspension(
        self, harness: M02Harness
    ) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        op = await harness.operator()
        await harness.tenancy.suspend_as_operator(op, buyer, "abuse")
        assert await error_code(harness.tenancy.reactivate_buyer(pub, buyer)) == (
            "tenant.suspended_by_operator"
        )
        assert await _state(harness, buyer) == "suspended"

    async def test_operator_suspension_audited_in_installation_stream(
        self, harness: M02Harness
    ) -> None:
        ws = await harness.seed_tenant("Work")
        op = await harness.operator()
        before = await harness.audit()
        await harness.tenancy.suspend_as_operator(op, ws, "abuse")
        added = _added(before, await harness.audit())
        assert [a for a in added if a.scope == "installation" and a.target_id == ws]
        assert [a for a in added if a.tenant_id == ws] == []

    # --- delegations ---

    async def test_delegation_expiry_capped_at_grant_expiry(self, harness: M02Harness) -> None:
        pub, _, grant = await _grant(harness, hours=1)
        assert grant.expires_at is not None
        await harness.advance(timedelta(minutes=50))
        pub = await harness.session(pub.actor.id, pub.tenant_id)  # the old one has expired
        token = await harness.tenancy.issue_delegation_token(
            pub, support_grant_id=grant.id, actions=["definitions.read"]
        )
        assert token.expires_at == grant.expires_at < harness.now() + DELEGATION_LIFETIME
        early = await harness.tenancy.issue_delegation_token(
            pub, support_grant_id=grant.id, actions=["definitions.read"]
        )
        await harness.advance(timedelta(minutes=10))
        assert await error_code(harness.resolve(early.token)) == "auth.unauthenticated"

    async def test_end_installation_access_revokes_outstanding_delegations_at_once(
        self, harness: M02Harness
    ) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        admin = await harness.member(buyer, "admin")
        i1 = await harness.seed_installation(buyer, pub.tenant_id)
        i2 = await harness.seed_installation(buyer, pub.tenant_id)
        t1, _ = await _delegation(harness, pub, i1, ["installation.manage"])
        t2, _ = await _delegation(harness, pub, i2, ["installation.manage"])
        await harness.tenancy.end_installation_access(admin, i1)
        assert await error_code(harness.resolve(t1)) == "auth.unauthenticated"
        assert (await harness.resolve(t2)).tenant_id == buyer

    async def test_install_delegation_reaches_only_its_new_installation(
        self, harness: M02Harness
    ) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        old = await harness.seed_installation(buyer, pub.tenant_id)
        token, inst = await harness.tenancy.issue_install_delegation(pub, buyer)
        assert inst != old and token.buyer_id == buyer
        dctx = await harness.resolve(token.token)
        assert await harness.tenancy.delegation_actions(dctx) == frozenset({"installation.manage"})
        ask = harness.tenancy.may_publisher
        assert (await ask(dctx, "installation.manage", inst)).allowed
        assert not (await ask(dctx, "installation.manage", old)).allowed
        stranger = await _buyer(harness, await _publisher(harness, "Other"))
        for target in (stranger, pub.tenant_id):
            assert await error_code(harness.tenancy.issue_install_delegation(pub, target)) == (
                "tenant.not_parent"
            )

    # --- identity refusals ---
    #
    # Contract section 3, *Identity refusals*: no operation is an existence oracle. One test per
    # ``IDENTITY_REFUSALS`` row, each with only its own operation's setup. Each drives its
    # operation through the contract's four cases — an id that names nothing, an id that is not an
    # id, an object that belongs to another workspace, and the caller's own where that is refused —
    # and asserts one ``(code, status)`` for all of them. A caller may name any id it likes on these
    # operations, so an answer that varied with the id would enumerate the ids that exist.

    async def test_identity_refusal_suspend_buyer(self, harness: M02Harness) -> None:
        """``suspend_buyer``: all four cases; the fourth is the publisher's own tenant (R21)."""
        pub, cases = await _tenant_cases(harness)
        await _one_code(
            "suspend_buyer",
            "buyer_id",
            lambda i: harness.tenancy.suspend_buyer(pub, i, None),
            cases,
        )

    async def test_identity_refusal_reactivate_buyer(self, harness: M02Harness) -> None:
        """``reactivate_buyer``: all four cases; the fourth is the publisher's own tenant (R21)."""
        pub, cases = await _tenant_cases(harness)
        await _one_code(
            "reactivate_buyer",
            "buyer_id",
            lambda i: harness.tenancy.reactivate_buyer(pub, i),
            cases,
        )

    async def test_identity_refusal_delete_buyer_tenant(self, harness: M02Harness) -> None:
        """``delete_buyer_tenant``: all four cases; the fourth is the publisher's own tenant."""
        pub, cases = await _tenant_cases(harness)
        await _one_code(
            "delete_buyer_tenant",
            "buyer_id",
            lambda i: harness.tenancy.delete_buyer_tenant(pub, i),
            cases,
        )

    async def test_identity_refusal_issue_install_delegation(self, harness: M02Harness) -> None:
        """``issue_install_delegation``: all four cases; the fourth is the publisher's own."""
        pub, cases = await _tenant_cases(harness)
        await _one_code(
            "issue_install_delegation",
            "buyer_id",
            lambda i: harness.tenancy.issue_install_delegation(pub, i),
            cases,
        )

    async def test_identity_refusal_request(self, harness: M02Harness) -> None:
        """``request``: all four cases; the fourth is the publisher's own tenant (R21)."""
        pub, cases = await _tenant_cases(harness)
        await _one_code(
            "request",
            "buyer_id",
            lambda i: harness.tenancy.request(
                pub, i, ["definitions.read"], timedelta(hours=1), "ticket 4711"
            ),
            cases,
        )

    async def test_identity_refusal_decide(self, harness: M02Harness) -> None:
        """``decide``: cases 1 to 3. The caller's own grant is the success path, not a refusal."""
        admin = await _buyer_admin(harness)
        cases = await _grant_cases(harness, *await _rival(harness))
        await _one_code(
            "decide", "grant_id", lambda i: harness.tenancy.decide(admin, i, True), cases
        )

    async def test_identity_refusal_revoke(self, harness: M02Harness) -> None:
        """``revoke``: cases 1 to 3. The caller's own grant is the success path, not a refusal."""
        admin = await _buyer_admin(harness)
        cases = await _grant_cases(harness, *await _rival(harness))
        await _one_code("revoke", "grant_id", lambda i: harness.tenancy.revoke(admin, i), cases)

    async def test_identity_refusal_get_export(self, harness: M02Harness) -> None:
        """``get_export``: cases 1 to 3. The caller's own export is the success path.

        The only identity-refusal test that starts an export, so an implementation that has not
        built exports can leave this one name out and run the rest.
        """
        pub = await _publisher(harness, "P1")
        rival = await _publisher(harness, "P2")
        rival_export = await harness.tenancy.start_export(rival)
        await _one_code(
            "get_export",
            "export_id",
            lambda i: harness.tenancy.get_export(pub, i),
            {
                "names nothing": UNKNOWN_IDS["exp"],
                "malformed": MALFORMED_ID,
                "another workspace's export": rival_export.id,
            },
        )

    async def test_identity_refusal_end_installation_access(self, harness: M02Harness) -> None:
        """``end_installation_access``: cases 1 to 3. The caller's own installation is the
        success path, not a refusal."""
        admin = await _buyer_admin(harness)
        cases = await _installation_cases(harness, *await _rival(harness))
        await _one_code(
            "end_installation_access",
            "installation_id",
            lambda i: harness.tenancy.end_installation_access(admin, i),
            cases,
        )

    async def test_identity_refusal_issue_delegation_token(self, harness: M02Harness) -> None:
        """``issue_delegation_token``: both id arguments answer the one code.

        Each gets cases 1 to 3. Case 4, the caller's own, is not driven on either, and both are
        recorded beside ``IDENTITY_REFUSALS_NOT_SWEPT``: for ``installation_id`` it would be a
        publisher as its own buyer, which every real implementation forbids; for
        ``support_grant_id`` there is no harness step that seeds a grant, and ``request`` refuses
        to make that one.
        """
        pub = await _publisher(harness, "P1")
        rival, rival_buyer = await _rival(harness)
        await _one_code(
            "issue_delegation_token",
            "installation_id",
            lambda i: harness.tenancy.issue_delegation_token(
                pub, installation_id=i, actions=["installation.manage"]
            ),
            await _installation_cases(harness, rival, rival_buyer),
        )
        await _one_code(
            "issue_delegation_token",
            "support_grant_id",
            lambda i: harness.tenancy.issue_delegation_token(
                pub, support_grant_id=i, actions=["definitions.read"]
            ),
            await _grant_cases(harness, rival, rival_buyer),
        )

    # --- the buyer's key ---

    async def test_buyer_key_rotates_itself_and_rotation_is_audited_in_buyers_log(
        self, harness: M02Harness
    ) -> None:
        pub = await _publisher(harness)
        out = await harness.tenancy.create_buyer_tenant(pub, "Acme", "en")
        key_ctx = await harness.resolve(out.api_key.value)
        before = await harness.audit()
        new_value = await harness.rotate_key(key_ctx)
        assert await error_code(harness.resolve(out.api_key.value)) == "auth.unauthenticated"
        assert (await harness.resolve(new_value)).tenant_id == out.tenant.id
        added = _added(before, await harness.audit())
        assert [a for a in added if a.tenant_id == out.tenant.id]
        assert [a for a in added if a.tenant_id == pub.tenant_id] == []

    async def test_publisher_cannot_mint_buyer_key_after_creation(
        self, harness: M02Harness
    ) -> None:
        for protocol in (Tenants, PublisherAccess, SupportGrants, TenantExports):
            names = [n for n in vars(protocol) if not n.startswith("_")]
            assert [n for n in names if "key" in n] == [], protocol.__name__
        pub = await _publisher(harness)
        out = await harness.tenancy.create_buyer_tenant(pub, "Acme", "en")
        row = await harness.create_row(out.tenant.id)
        assert await error_code(harness.mint_buyer_key(pub, row)) == "auth.forbidden"

    async def test_create_buyer_returns_its_api_key_once(self, harness: M02Harness) -> None:
        pub = await _publisher(harness)
        out = await harness.tenancy.create_buyer_tenant(pub, "Acme", "en")
        assert out.api_key.role == "admin"
        assert out.api_key.expires_at == harness.now() + BUYER_FIRST_KEY_LIFETIME
        key_ctx = await harness.resolve(out.api_key.value)
        assert key_ctx.tenant_id == out.tenant.id != pub.tenant_id
        value = out.api_key.value.get_secret_value()
        reads: list[object] = [
            out,
            await harness.tenancy.list_buyer_tenants(pub, PageParams()),
            await harness.tenancy.get_tenant_state(key_ctx),
            await harness.events(),
            [a.text for a in await harness.audit()],
        ]
        assert [r for r in reads if value in _shown(r)] == []

    async def test_create_buyer_refused_unless_operator_made_caller_a_publisher(
        self, harness: M02Harness
    ) -> None:
        tenant, _, owner = await _owned(harness)
        assert await error_code(harness.tenancy.create_buyer_tenant(owner, "B", "en")) == (
            "tenant.not_publisher"
        )
        await harness.tenancy.set_publisher_status_as_operator(
            await harness.operator(), tenant, True
        )
        assert (await harness.tenancy.create_buyer_tenant(owner, "B", "en")).tenant.has_parent

    async def test_publisher_status_set_by_operator_only(self, harness: M02Harness) -> None:
        tenant, _, owner = await _owned(harness)
        other = await harness.seed_tenant("Other")
        for target in (tenant, other):
            call = harness.tenancy.set_publisher_status_as_operator(owner, target, True)
            assert await error_code(call) == "auth.operator_required"
        assert not (await harness.tenancy.get_tenant_state(owner)).is_publisher
        out = await harness.tenancy.set_publisher_status_as_operator(
            await harness.operator(), tenant, True
        )
        assert out.is_publisher and (await harness.tenancy.get_tenant_state(owner)).is_publisher
        changed = [
            e for e in await harness.events() if e.type == "tenancy.tenant.publisher_status_changed"
        ]
        assert [(e.scope, e.payload) for e in changed] == [
            ("installation", {"tenant_id": tenant, "is_publisher": True})
        ]

    async def test_create_owner_membership_takes_tenant_and_user_from_lifecycle_row(
        self, harness: M02Harness
    ) -> None:
        # The definer: tenant and user come from a create row of this transaction, and nothing
        # else can name them (its only parameter is the row).
        tenant, user = await harness.seed_tenant("Fresh"), await harness.user()
        delete_row = await harness.plant_create_row(tenant, user, op="delete")
        assert await error_code(harness.create_owner_membership(delete_row)) is not None
        earlier = await harness.plant_create_row(tenant, user, earlier_transaction=True)
        assert await error_code(harness.create_owner_membership(earlier)) is not None
        assert await harness.owners(tenant) == []
        await harness.create_owner_membership(await harness.plant_create_row(tenant, user))
        assert await harness.owners(tenant) == [user]
        # and sign-up goes through it: the new tenant's only owner is the signing-up user
        existing, existing_owner, _ = await _owned(harness, "Existing")
        other = await harness.user()
        ref = await harness.tenancy.create_personal_tenant("Ana", "en", other)
        assert await harness.owners(ref.id) == [other]
        assert await harness.owners(existing) == [existing_owner]

    async def test_sign_up_tenant_created_with_owner_and_key_without_credential(
        self, harness: M02Harness
    ) -> None:
        user = await harness.user()
        ref = await harness.tenancy.create_personal_tenant("Ana", "es", user)
        assert await harness.owners(ref.id) == [user]
        assert await harness.live_credentials(ref.id) == 0
        assert await harness.key_versions(ref.id) == []  # created after commit, by the job
        assert await harness.run_key_worker() == 1
        assert await harness.key_versions(ref.id) == [1]
        assert await _state(harness, ref.id) == "active"

    async def test_create_buyer_creates_the_buyers_key_not_the_publishers(
        self, harness: M02Harness
    ) -> None:
        pub = await _publisher(harness)
        assert await harness.key_versions(pub.tenant_id) == [1]
        out = await harness.tenancy.create_buyer_tenant(pub, "Acme", "en")
        assert await harness.key_versions(out.tenant.id) == [1]
        assert await harness.key_versions(pub.tenant_id) == [1]

    # --- deletion ---

    async def test_deletion_destroys_tenant_key_at_once(self, harness: M02Harness) -> None:
        tenant, user, owner = await _owned(harness, "Home")
        secret = await harness.vault.create_secret(owner, "k", _secret())
        await harness.tenancy.delete_current_tenant(owner, "Home")
        assert await harness.key_versions(tenant) == []
        assert not await harness.secret_stored(tenant, secret.id)
        restore = await harness.restore_session(user, tenant)
        assert await error_code(harness.vault.get_secret_meta(restore, secret.id)) == (
            "vault.secret_not_found"
        )

    async def test_deletion_removes_queued_jobs_and_credentials(self, harness: M02Harness) -> None:
        user = await harness.user()
        tenant = (await harness.tenancy.create_personal_tenant("Ana", "en", user)).id
        owner = await harness.session(user, tenant)
        api_key, run = await harness.bearer("api_key", tenant), await harness.bearer("run", tenant)
        for value in (api_key, run):
            assert (await harness.resolve(value)).tenant_id == tenant
        await harness.tenancy.delete_current_tenant(owner, "Ana")
        for value in (api_key, run):  # the row is gone, not merely refused for the state
            assert await error_code(harness.resolve(value)) == "auth.unauthenticated"
        assert await harness.live_credentials(tenant) == 0
        assert await harness.run_key_worker() == 0
        assert await harness.key_versions(tenant) == []

    async def test_deletion_writes_tombstone(self, harness: M02Harness) -> None:
        tenant, _, owner = await _owned(harness, "Home")
        assert not await harness.tombstoned(tenant)
        await harness.tenancy.delete_current_tenant(owner, "Home")
        assert await harness.tombstoned(tenant)
        steps = await harness.deletion_steps(tenant)
        assert steps.index("enqueue_tenant_purge") < steps.index("revoke_tenant_credentials")

    async def test_deletion_audit_entry_committed_with_deletion(self, harness: M02Harness) -> None:
        tenant, _, owner = await _owned(harness, "Home")
        before = await harness.audit()
        out = await harness.tenancy.delete_current_tenant(owner, "Home")
        assert out.state == "deleted" and out.purge_after == harness.now() + GRACE
        assert await harness.deletion_steps(tenant) == list(DELETION_STEPS)
        added = _added(before, await harness.audit())
        assert [a for a in added if (a.scope, a.tenant_id) == ("tenant", tenant)]
        deleted = [e for e in await harness.events() if e.type == "tenancy.tenant.deleted"]
        assert [(e.tenant_id, e.payload["by"]) for e in deleted] == [(tenant, "owner")]

    async def test_deletion_is_atomic(self, harness: M02Harness) -> None:
        for step in DELETION_STEPS:
            tenant, _, owner = await _owned(harness, "Home")
            secret = await harness.vault.create_secret(owner, "k", _secret())
            await harness.fail_step(step)
            assert await error_code(harness.tenancy.delete_current_tenant(owner, "Home")), step
            assert (await harness.tenancy.get_tenant_state(owner)).state == "active", step
            assert await harness.key_versions(tenant) == [1], step
            assert (await harness.vault.get_secret_meta(owner, secret.id)).id == secret.id, step
            assert not await harness.tombstoned(tenant), step
            assert await harness.deletion_steps(tenant) == [], step
            assert [e for e in await harness.events() if e.tenant_id == tenant] == [], step
        # and the same deletion, not told to fail, commits
        await harness.tenancy.delete_current_tenant(owner, "Home")
        assert await _state(harness, tenant) == "deleted"

    async def test_delete_buyer_destroys_buyer_keys_not_publishers(
        self, harness: M02Harness
    ) -> None:
        pub = await _publisher(harness)
        out = await harness.tenancy.create_buyer_tenant(pub, "Acme", "en")
        key_ctx = await harness.resolve(out.api_key.value)
        theirs = await harness.vault.create_secret(key_ctx, "b", _secret())
        mine = await harness.vault.create_secret(pub, "p", _secret())
        await harness.tenancy.delete_buyer_tenant(pub, out.tenant.id)
        assert await harness.key_versions(out.tenant.id) == []
        assert not await harness.secret_stored(out.tenant.id, theirs.id)
        assert await harness.key_versions(pub.tenant_id) == [1]
        assert (await harness.vault.get_secret_meta(pub, mine.id)).id == mine.id
        assert (await harness.resolve(await harness.bearer("api_key", pub.tenant_id))).tenant_id

    async def test_publisher_cannot_destroy_own_keys_through_buyer_operation(
        self, harness: M02Harness
    ) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        assert await error_code(harness.tenancy.delete_buyer_tenant(pub, pub.tenant_id)) == (
            "tenant.not_found"
        )
        assert await harness.key_versions(pub.tenant_id) == [1]
        assert await _state(harness, pub.tenant_id) == "active"
        own = await harness.lifecycle_definer_refusals(pub, pub.tenant_id)
        assert own and all(code is not None for code in own.values()), own
        assert await harness.key_versions(pub.tenant_id) == [1]
        child = await harness.lifecycle_definer_refusals(pub, buyer)  # the control: it runs
        assert set(child) == set(own) and all(code is None for code in child.values()), child
        assert await harness.key_versions(buyer) == []

    # --- restore and grace end ---

    async def test_restore_within_grace(self, harness: M02Harness) -> None:
        tenant, user, owner = await _owned(harness, "Home")
        secret = await harness.vault.create_secret(owner, "k", _secret())
        await harness.tenancy.delete_current_tenant(owner, "Home")
        await harness.advance(GRACE - timedelta(days=1))
        restore = await harness.restore_session(user, tenant)
        out = await harness.tenancy.restore_current_tenant(restore)
        assert (out.state, out.purge_after) == ("active", None)
        assert await error_code(harness.vault.get_secret_meta(restore, secret.id)) == (
            "vault.secret_not_found"
        )

    async def test_restored_tenant_can_store_new_secrets(self, harness: M02Harness) -> None:
        tenant, user, owner = await _owned(harness, "Home")
        await harness.tenancy.delete_current_tenant(owner, "Home")
        restore = await harness.restore_session(user, tenant)
        assert await harness.key_versions(tenant) == []
        await harness.tenancy.restore_current_tenant(restore)
        assert await harness.key_versions(tenant) == [1]
        fresh = await harness.session(user, tenant)
        assert (await harness.vault.create_secret(fresh, "new", _secret())).name == "new"

    async def test_restore_after_grace_refused(self, harness: M02Harness) -> None:
        tenant, user, owner = await _owned(harness, "Home")
        await harness.tenancy.delete_current_tenant(owner, "Home")
        await harness.advance(GRACE - timedelta(minutes=1))
        restore = await harness.restore_session(user, tenant)  # inside the grace
        await harness.advance(timedelta(minutes=1, seconds=1))  # its access token still live
        assert await error_code(harness.tenancy.restore_current_tenant(restore)) == (
            "tenant.grace_expired"
        )
        assert await _state(harness, tenant) == "deleted"

    async def test_restore_reenables_no_triggers_or_deliveries(self, harness: M02Harness) -> None:
        """Deletion stops the tenant's triggers and restore turns none back on (section 2, *The
        deletion transaction*): their connections lost their secrets. Outbound deliveries are
        M12's, which delivers from phase 5; this asserts the triggers half.

        The reactivation half is the control: after a suspension M11 **does** turn its triggers
        back on, so "nothing enabled after restore" is the consumer's decision and not a consumer
        that never ran.
        """
        tenant, user, owner = await _owned(harness, "Home")
        trigger = await harness.seed_trigger(tenant)
        assert await harness.enabled_triggers(tenant) == [trigger]
        await harness.tenancy.delete_current_tenant(owner, "Home")
        assert await harness.enabled_triggers(tenant) == []
        restore = await harness.restore_session(user, tenant)
        assert (await harness.tenancy.restore_current_tenant(restore)).state == "active"
        assert await harness.enabled_triggers(tenant) == []

        other = await harness.seed_tenant("Work")
        paused = await harness.seed_trigger(other)
        op = await harness.operator()
        await harness.tenancy.suspend_as_operator(op, other, "abuse")
        assert await harness.enabled_triggers(other) == []
        await harness.tenancy.reactivate_as_operator(op, other)
        assert await harness.enabled_triggers(other) == [paused]

    async def test_lifecycle_event_reaches_consumer_through_m2_reader(
        self, harness: M02RealHarness
    ) -> None:
        op = await harness.operator()
        ws, other = await harness.seed_tenant("Work"), await harness.seed_tenant("Other")
        await harness.tenancy.suspend_as_operator(op, ws, "abuse")
        await harness.tenancy.suspend_as_operator(op, other, "abuse")
        await harness.tenancy.reactivate_as_operator(op, other)
        # The consumer holds no credential and names no tenant: each row's own tenant and type
        # arrive through M2's reader, so two rows of two tenants apply to their own tenants.
        row = await harness.outbox_id(ws, "tenancy.tenant.suspended")
        assert await harness.consume_lifecycle_event(row) == (ws, "suspended")
        back = await harness.outbox_id(other, "tenancy.tenant.reactivated")
        assert await harness.consume_lifecycle_event(back) == (other, "reactivated")

    async def test_buyer_owner_restores_publisher_deletion_and_publisher_is_notified(
        self, harness: M02Harness
    ) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        user = await harness.user()
        await harness.member(buyer, "owner", user=user)
        await harness.tenancy.delete_buyer_tenant(pub, buyer)
        restore = await harness.restore_session(user, buyer)
        assert (await harness.tenancy.restore_current_tenant(restore)).state == "active"
        notes = [e for e in await harness.events() if e.type == "tenancy.buyer.restored"]
        assert [(e.tenant_id, e.payload["buyer_id"]) for e in notes] == [(pub.tenant_id, buyer)]
        # a tenant undoing its own deletion notifies nobody
        tenant, own_user, owner = await _owned(harness, "Solo")
        await harness.tenancy.delete_current_tenant(owner, "Solo")
        await harness.tenancy.restore_current_tenant(
            await harness.restore_session(own_user, tenant)
        )
        assert len([e for e in await harness.events() if e.type == "tenancy.buyer.restored"]) == 1

    async def test_grace_end_emits_purged(self, harness: M02Harness) -> None:
        tenant, _, owner = await _owned(harness, "Home")
        await harness.tenancy.delete_current_tenant(owner, "Home")

        def purged(events: list[Event]) -> list[tuple[str, dict[str, Any]]]:
            return [(e.scope, e.payload) for e in events if e.type == "tenancy.tenant.purged"]

        await harness.advance(GRACE - timedelta(seconds=1))
        await harness.run_grace_end()
        assert purged(await harness.events()) == [] and await harness.tenant_row_exists(tenant)
        await harness.advance(timedelta(seconds=1))  # purge_after
        await harness.run_grace_end()
        assert purged(await harness.events()) == [("installation", {"tenant_id": tenant})]

    async def test_grace_end_purge_runs_every_module_purge_then_deletes_tenant_row(
        self, harness: M02Harness
    ) -> None:
        tenant, _, owner = await _owned(harness, "Home")
        kept, _, _ = await _owned(harness, "Kept")
        await harness.tenancy.delete_current_tenant(owner, "Home")
        await harness.advance(GRACE)
        await harness.run_grace_end()
        assert await harness.purge_steps(tenant) == [*MODULE_PURGE_SCHEMAS, "oaf", "m02_tenancy"]
        assert not await harness.tenant_row_exists(tenant)
        assert await harness.tenant_row_exists(kept) and await harness.purge_steps(kept) == []

    async def test_restore_login_within_grace_admits_restore_and_reads_only(
        self, harness: M02Harness
    ) -> None:
        tenant, user, owner = await _owned(harness, "Home")
        await harness.tenancy.delete_current_tenant(owner, "Home")
        restore = await harness.restore_session(user, tenant)
        state = await harness.tenancy.get_tenant_state(restore)
        assert (state.id, state.state) == (tenant, "deleted")
        assert await error_code(harness.tenancy.delete_current_tenant(restore, "Home")) is not None
        assert await error_code(harness.tenancy.start_export(restore)) is not None
        assert await error_code(harness.vault.create_secret(restore, "k", _secret())) is not None
        assert (await harness.tenancy.restore_current_tenant(restore)).state == "active"

    async def test_operator_endpoints_refuse_non_operator(self, harness: M02Harness) -> None:
        _, _, owner = await _owned(harness)
        ws = await harness.seed_tenant("Work")
        tenancy = harness.tenancy
        for call in (
            tenancy.suspend_as_operator(owner, ws, None),
            tenancy.reactivate_as_operator(owner, ws),
            tenancy.set_publisher_status_as_operator(owner, ws, True),
            tenancy.list_workspaces_for_operator(owner, PageParams()),
        ):
            assert await error_code(call) == "auth.operator_required"
        assert await _state(harness, ws) == "active"
        assert (await tenancy.suspend_as_operator(await harness.operator(), ws, None)).state == (
            "suspended"
        )

    async def test_operator_list_shows_no_tenant_data(self, harness: M02Harness) -> None:
        pub = await _publisher(harness)
        out = await harness.tenancy.create_buyer_tenant(pub, "Acme", "en")
        await harness.tenancy.suspend_buyer(pub, out.tenant.id, "unpaid")
        op = await harness.operator()
        page = await harness.tenancy.list_workspaces_for_operator(op, PageParams())
        rows = {row.id: row.model_dump() for row in page.items}
        assert {pub.tenant_id, out.tenant.id} <= set(rows)
        for row in rows.values():
            assert set(row) == {"id", "name", "kind", "state", "created_at"}, row
        assert (rows[out.tenant.id]["kind"], rows[out.tenant.id]["state"]) == ("buyer", "suspended")
        suspended = await harness.tenancy.list_workspaces_for_operator(
            op, PageParams(), "suspended"
        )
        assert [row.id for row in suspended.items] == [out.tenant.id]
        value = out.api_key.value.get_secret_value()
        assert value not in _shown(page) and "unpaid" not in _shown(page)

    # --- REAL_ONLY: definers, roles, other transactions, the outbox ---

    async def test_tenancy_definers_refuse_delegation_run_and_job_at_the_database(
        self, harness: M02RealHarness
    ) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        inst = await harness.seed_installation(buyer, pub.tenant_id)
        _, dctx = await _delegation(harness, pub, inst, ["installation.manage"])
        calls = (
            "SELECT m02_tenancy.create_buyer_tenant('x', 'en')",
            "SELECT m02_tenancy.delete_current_tenant('Acme')",
            "SELECT m02_tenancy.restore_current_tenant()",
            "SELECT m02_tenancy.set_support_grant_state(gen_random_uuid(), 'approved')",
            "SELECT m02_tenancy.request_support_grant(gen_random_uuid(), "
            "ARRAY['definitions.read'], interval '1 hour', 'r')",
        )
        for kind in ("run", "job", "approval_link"):
            ctx = await harness.context(buyer, kind)
            for call in calls:
                assert await harness.definer_refused(ctx, call), (kind, call)
        for call in calls:
            assert await harness.definer_refused(dctx, call), ("delegation", call)
        admin = await harness.member(buyer, "admin")
        for call in calls[1:3]:  # delete and restore: an owner's session only
            assert await harness.definer_refused(admin, call), ("admin", call)

    async def test_lifecycle_row_from_another_transaction_refused(
        self, harness: M02RealHarness
    ) -> None:
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        row = await harness.lifecycle_row_committed_earlier(pub, buyer)
        for definer in (
            "m03_vault.destroy_tenant_keys_for",
            "oaf.enqueue_tenant_purge_for",
            "oaf.revoke_tenant_credentials_for",
        ):
            assert await harness.call_for_definer(pub, definer, row) is not None, definer
        assert await harness.key_versions(buyer) == [1]

    async def test_operator_cannot_read_workspace_data_through_lifecycle_definers(
        self, harness: M02RealHarness
    ) -> None:
        op = await harness.operator()
        seeded = await harness.seed_tenant("Work")
        columns = await harness.definer_columns(
            op, "SELECT * FROM m02_tenancy.list_workspaces_for_operator(NULL, 50, NULL)"
        )
        assert columns == {"id", "name", "kind", "state", "created_at"}
        for table in (
            "m02_tenancy.support_grants",
            "m02_tenancy.delegations",
            "m02_tenancy.exports",
            "m02_tenancy.outbox",
        ):
            assert await harness.visible_rows(op, table) == 0, table
        # ``tenants`` is the one table where zero is the wrong demand: an operator is signed in to
        # a workspace and reads that workspace. So the property is **exactly its own row and no
        # other**, asserted as a set of ids against the two identities this test already holds —
        # ``op.tenant_id`` and the id ``seed_tenant`` returned.
        #
        # Not a count, and not names: one row is also what an implementation shows that hides the
        # operator's own row and exposes somebody else's, and a count or a non-matching name cannot
        # tell those apart. Nothing here assumes the own row is visible — that it is, and that
        # nothing else is, is the measurement.
        visible = await harness.visible_tenant_ids(op)
        assert seeded not in visible, visible  # the leak this test exists to catch
        assert visible == {op.tenant_id}, visible  # its own row, and only that

    async def test_grace_end_purge_removes_oaf_authority_rows(
        self, harness: M02RealHarness
    ) -> None:
        tenant, _, owner = await _owned(harness, "Home")
        await harness.tenancy.delete_current_tenant(owner, "Home")
        await harness.advance(GRACE)
        await harness.run_grace_end()
        rows = await harness.authority_rows(tenant)
        assert set(rows) >= {
            "memberships",
            "credentials",
            "credential_grants",
            "jobs",
            "installations",
            "support_grant_links",
            "lifecycle_ops",
            "tenant_links",
        }
        assert {table: n for table, n in rows.items() if n} == {}

    async def test_module_purge_definer_refuses_unclaimed_tenant(
        self, harness: M02RealHarness
    ) -> None:
        tenant, _, owner = await _owned(harness, "Home")
        await harness.tenancy.delete_current_tenant(owner, "Home")
        for schema in MODULE_PURGE_SCHEMAS:
            assert await harness.module_purge_refused(schema, tenant), schema

    async def test_tenant_lifecycle_event_returns_tenant_and_type_only(
        self, harness: M02RealHarness
    ) -> None:
        ws = await harness.seed_tenant("Work")
        await harness.tenancy.suspend_as_operator(await harness.operator(), ws, "abuse")
        suspended = await harness.outbox_id(ws, "tenancy.tenant.suspended")
        assert await harness.lifecycle_event(suspended) == (ws, "suspended")
        pub = await _publisher(harness)
        buyer = await _buyer(harness, pub)
        await harness.tenancy.request(pub, buyer, ["definitions.read"], timedelta(hours=1), "r")
        # emitted in the buyer's tenant (the event is about the buyer's grant)
        other = await harness.outbox_id(buyer, "tenancy.support_grant.requested")
        assert await harness.lifecycle_event_refused(other)

    async def test_events_emitted_in_same_transaction(self, harness: M02RealHarness) -> None:
        tenant, _, owner = await _owned(harness, "Home")
        await harness.fail_step("revoke_tenant_credentials")
        assert await error_code(harness.tenancy.delete_current_tenant(owner, "Home")) is not None
        assert "tenancy.tenant.deleted" not in await harness.outbox_types(tenant)
        await harness.tenancy.delete_current_tenant(owner, "Home")
        assert "tenancy.tenant.deleted" in await harness.outbox_types(tenant)
