"""Phase 5 identity: key scopes, per-minute limits, ``permitted_actions`` and the OAuth client
session trio (oaf-kernel#17, against M01 as amended by glue#258).

The suite carries one phase-5 name, ``test_api_key_scope_narrows_never_widens``, and that name
states the property "a scope never widens a role". **Ignoring the scope entirely satisfies it** --
measured: with ``_scope_allows`` stubbed to ``return True`` the suite test still passes, while
``test_a_scope_narrows_what_the_role_gave`` below fails. So the narrowing half is tested here,
where a fake-only test may name the mechanism.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import SecretStr

from oaf_kernel.contracts.m01_identity import (
    ActionSpec,
    ApiKeyScope,
    RateLimit,
    Role,
    Target,
    TargetRef,
    TenantContext,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m01_identity import error_code

from .test_m01_fake import FakeM01Harness

pytestmark = pytest.mark.anyio

ACTIONS = (
    ActionSpec(name="run.read", min_role="viewer", shareable=True, reads_only=True),
    ActionSpec(name="run.start", min_role="operator"),
    ActionSpec(name="workflow.read", min_role="builder", shareable=True, reads_only=True),
    ActionSpec(name="member.list", min_role="viewer", reads_only=True),
    ActionSpec(name="tenant.settings", min_role="admin"),
)
WF = TargetRef(kind="workflow", id="wf_one")
OTHER_WF = TargetRef(kind="workflow", id="wf_two")
LATE = timedelta(days=1)


@pytest.fixture
def h() -> FakeM01Harness:
    return FakeM01Harness()


async def _owner(h: FakeM01Harness) -> TenantContext:
    h.fake.declare_actions(ACTIONS)
    await h.member("owner@example.com", "A", "owner")
    return await h.member_context("owner@example.com", "A")


async def _key(
    h: FakeM01Harness,
    role: Role = "owner",
    scope: ApiKeyScope | None = None,
    rate_limit: RateLimit | None = None,
) -> TenantContext:
    ctx = await _owner(h)
    _, value = await h.fake.create_api_key(ctx, "k", role, h.now() + LATE, scope, rate_limit)
    return h.fake.resolve_bearer(value)


async def _allows(
    h: FakeM01Harness, ctx: TenantContext, action: str, target: Target | None = None
) -> bool:
    try:
        await h.fake.authorize(ctx, action, target)
    except ApiError:
        return False
    return True


# --- the narrowing half, which the suite name cannot see ---------------------------------------


async def test_a_scope_narrows_what_the_role_gave(h: FakeM01Harness) -> None:
    """The half ``test_api_key_scope_narrows_never_widens`` passes without: an owner key whose
    scope names one action can do that action and nothing else its role would otherwise allow."""
    key = await _key(h, "owner", ApiKeyScope(actions=frozenset({"run.read"})))
    assert await _allows(h, key, "run.read", Target(ref=WF))
    for denied in ("run.start", "workflow.read", "member.list", "tenant.settings"):
        assert not await _allows(h, key, denied, Target(ref=WF)), denied


async def test_scope_targets_match_the_ref_or_any_parent(h: FakeM01Harness) -> None:
    """ "Run workflow X only": a scope naming X admits a run *of* X, through ``Target.parents``."""
    key = await _key(
        h, "owner", ApiKeyScope(actions=frozenset({"run.start"}), targets=frozenset({WF}))
    )
    assert await _allows(h, key, "run.start", Target(ref=WF))  # the target itself
    run_of_wf = Target(ref=TargetRef(kind="run", id="run_1"), parents=(WF,))
    assert await _allows(h, key, "run.start", run_of_wf)  # a run of it
    run_of_other = Target(ref=TargetRef(kind="run", id="run_2"), parents=(OTHER_WF,))
    assert not await _allows(h, key, "run.start", run_of_other)
    assert not await _allows(h, key, "run.start", Target(ref=OTHER_WF))


async def test_a_non_empty_targets_set_leaves_untargeted_actions_to_actions_alone(
    h: FakeM01Harness,
) -> None:
    """The withdrawn rule (glue#258) refused these, which made scopes that could never do
    anything. ``member.list`` takes no target, so ``actions`` governs it."""
    key = await _key(
        h,
        "owner",
        ApiKeyScope(actions=frozenset({"member.list", "run.start"}), targets=frozenset({WF})),
    )
    assert await _allows(h, key, "member.list")  # no target to match: actions alone
    assert await _allows(h, key, "run.start", Target(ref=WF))
    assert not await _allows(h, key, "run.start", Target(ref=OTHER_WF))


async def test_rotation_keeps_the_scope_and_the_limit(h: FakeM01Harness) -> None:
    """A rotation that dropped the scope would hand back the whole role under a new value."""
    scope = ApiKeyScope(actions=frozenset({"run.read"}))
    ctx = await _owner(h)
    _, value = await h.fake.create_api_key(
        ctx, "k", "owner", h.now() + LATE, scope, RateLimit(requests_per_minute=60)
    )
    # self-rotating keys are the ones that can rotate; plant one directly
    key_row = next(iter(h.fake._api_keys.values()))
    key_row.self_rotating = True
    rotated_view, rotated = await h.fake.rotate_current_api_key(h.fake.resolve_bearer(value))
    assert rotated_view.scope == scope
    assert rotated_view.rate_limit == RateLimit(requests_per_minute=60)
    new_ctx = h.fake.resolve_bearer(rotated)
    assert await _allows(h, new_ctx, "run.read", Target(ref=WF))
    assert not await _allows(h, new_ctx, "tenant.settings")


# --- creation refusals --------------------------------------------------------------------


async def test_scope_invalid_is_for_a_name_that_does_not_exist(h: FakeM01Harness) -> None:
    ctx = await _owner(h)
    unknown_action = ApiKeyScope(actions=frozenset({"nope.x"}))
    assert (
        await error_code(h.fake.create_api_key(ctx, "k", "owner", h.now() + LATE, unknown_action))
        == "auth.scope_invalid"
    )
    unknown_kind = ApiKeyScope(
        actions=frozenset({"run.read"}), targets=frozenset({TargetRef(kind="nope", id="x_1")})
    )
    assert (
        await error_code(h.fake.create_api_key(ctx, "k", "owner", h.now() + LATE, unknown_kind))
        == "auth.scope_invalid"
    )


async def test_a_real_kind_naming_nothing_is_accepted(h: FakeM01Harness) -> None:
    """M1 holds no other module's data, so it cannot tell a live ``wf_…`` from a deleted one."""
    ctx = await _owner(h)
    nonexistent = ApiKeyScope(
        actions=frozenset({"run.read"}),
        targets=frozenset({TargetRef(kind="workflow", id="wf_never_existed")}),
    )
    view, _ = await h.fake.create_api_key(ctx, "k", "owner", h.now() + LATE, nonexistent)
    assert view.scope == nonexistent


async def test_an_empty_set_is_request_validation_not_scope_invalid(h: FakeM01Harness) -> None:
    """Every name in such a scope may be real; the scope named nothing at all."""
    ctx = await _owner(h)
    for bad in (
        ApiKeyScope(actions=frozenset()),
        ApiKeyScope(actions=frozenset({"run.read"}), targets=frozenset()),
    ):
        assert (
            await error_code(h.fake.create_api_key(ctx, "k", "owner", h.now() + LATE, bad))
            == "request.validation"
        ), bad


async def test_request_validation_wins_when_a_scope_earns_both_codes(h: FakeM01Harness) -> None:
    """Malformed before its contents are worth judging."""
    ctx = await _owner(h)
    both = ApiKeyScope(actions=frozenset({"nope.x"}), targets=frozenset())
    assert (
        await error_code(h.fake.create_api_key(ctx, "k", "owner", h.now() + LATE, both))
        == "request.validation"
    )


async def test_rate_limit_bounds_and_what_rate_limit_for_returns(h: FakeM01Harness) -> None:
    ctx = await _owner(h)
    for bad in (0, 1201):
        assert (
            await error_code(
                h.fake.create_api_key(
                    ctx, "k", "owner", h.now() + LATE, None, RateLimit(requests_per_minute=bad)
                )
            )
            == "request.validation"
        ), bad
    for good in (1, 1200):
        _, value = await h.fake.create_api_key(
            ctx, "k", "owner", h.now() + LATE, None, RateLimit(requests_per_minute=good)
        )
        limit = await h.fake.rate_limit_for(h.fake.resolve_bearer(value))
        assert limit is not None and limit.requests_per_minute == good
    plain = await _key(h)  # no limit: M12's default applies
    assert await h.fake.rate_limit_for(plain) is None


# --- permitted_actions ---------------------------------------------------------------------


async def test_permitted_actions_is_role_intersect_scope(h: FakeM01Harness) -> None:
    # ROLE_ORDER is viewer < operator < builder < admin < owner, so a builder clears run.start.
    operator = await _key(h, "operator")
    assert await h.fake.permitted_actions(operator) == frozenset(
        {"run.read", "run.start", "member.list"}
    )  # not workflow.read (builder) or tenant.settings (admin)
    scoped = await _key(h, "builder", ApiKeyScope(actions=frozenset({"run.read"})))
    assert await h.fake.permitted_actions(scoped) == frozenset({"run.read"})


async def test_permitted_actions_applies_suspension(h: FakeM01Harness) -> None:
    """Suspension restricts by action and M1 holds that state, so the set stays honest about
    operations rather than listing writes every call would refuse."""
    key = await _key(h, "owner")
    assert "tenant.settings" in await h.fake.permitted_actions(key)
    h.fake.set_tenant(h.tenant("A"), state="suspended")
    after = await h.fake.permitted_actions(key)
    assert after == frozenset({"run.read", "workflow.read", "member.list"})  # reads_only, owner
    assert "tenant.settings" not in after and "run.start" not in after


async def test_permitted_actions_ignores_targets_and_is_not_a_decision(h: FakeM01Harness) -> None:
    """A scope naming one workflow still lists the operation: the answer is about actions. The
    call on another target is still refused, which is the same answer REST gives."""
    key = await _key(
        h, "owner", ApiKeyScope(actions=frozenset({"run.start"}), targets=frozenset({WF}))
    )
    assert await h.fake.permitted_actions(key) == frozenset({"run.start"})
    assert not await _allows(h, key, "run.start", Target(ref=OTHER_WF))


# --- the OAuth client session trio -----------------------------------------------------------


async def _oauth(h: FakeM01Harness):  # type: ignore[no-untyped-def]
    ctx = await _owner(h)
    return await h.fake.issue_oauth_client_session(ctx, "cli_A")


async def test_issue_returns_an_access_and_a_refresh_token(h: FakeM01Harness) -> None:
    tokens = await _oauth(h)
    assert tokens.token_type == "Bearer"
    assert tokens.expires_in == 900  # the 15-minute session
    assert await _allows(h, h.fake.resolve_bearer(tokens.access_token), "run.read", Target(ref=WF))


async def test_refresh_rotates_and_the_old_value_is_spent(h: FakeM01Harness) -> None:
    first = await _oauth(h)
    second = await h.fake.refresh_oauth_client_session("cli_A", first.refresh_token)
    assert second.refresh_token.get_secret_value() != first.refresh_token.get_secret_value()
    # presenting the spent one revokes the chain
    assert (
        await error_code(h.fake.refresh_oauth_client_session("cli_A", first.refresh_token))
        == "auth.refresh_reused"
    )
    assert (
        await error_code(h.fake.refresh_oauth_client_session("cli_A", second.refresh_token))
        == "auth.refresh_invalid"
    )  # the chain went with it


async def test_another_clients_spent_token_revokes_nothing(h: FakeM01Harness) -> None:
    """The binding is checked before the reuse rule, or a client could present a rival's spent
    token and take the rival's chain down."""
    first = await _oauth(h)
    second = await h.fake.refresh_oauth_client_session("cli_A", first.refresh_token)
    assert (
        await error_code(h.fake.refresh_oauth_client_session("cli_B", first.refresh_token))
        == "auth.refresh_invalid"
    )
    # cli_A's chain is untouched: the live token still works
    third = await h.fake.refresh_oauth_client_session("cli_A", second.refresh_token)
    assert third.access_token.get_secret_value()


async def test_revoke_takes_an_access_token_and_kills_the_chain(h: FakeM01Harness) -> None:
    tokens = await _oauth(h)
    await h.fake.revoke_oauth_client_session("cli_A", tokens.access_token)
    assert (
        await error_code(h.fake.refresh_oauth_client_session("cli_A", tokens.refresh_token))
        == "auth.refresh_invalid"
    )


async def test_revoke_accepts_an_expired_access_token(h: FakeM01Harness) -> None:
    """Otherwise "a client that revokes its access token cannot refresh its way back in" is false
    for any client that logs out more than fifteen minutes after its last refresh."""
    tokens = await _oauth(h)
    h.fake.advance(timedelta(minutes=16))  # the access token has expired
    await h.fake.revoke_oauth_client_session("cli_A", tokens.access_token)
    assert (
        await error_code(h.fake.refresh_oauth_client_session("cli_A", tokens.refresh_token))
        == "auth.refresh_invalid"
    )


async def test_revoke_of_another_clients_token_is_a_no_op_and_says_nothing(
    h: FakeM01Harness,
) -> None:
    """RFC 7009 requires 200, and a 404 would say which tokens exist -- and whose."""
    tokens = await _oauth(h)
    await h.fake.revoke_oauth_client_session("cli_B", tokens.refresh_token)  # returns normally
    await h.fake.revoke_oauth_client_session("cli_A", SecretStr("never-issued"))
    fresh = await h.fake.refresh_oauth_client_session("cli_A", tokens.refresh_token)
    assert fresh.access_token.get_secret_value()  # cli_A's chain survived cli_B's attempt
