"""Phase 5 identity: key scopes, per-minute limits, ``permitted_actions`` and the OAuth client
session trio (oaf-kernel#17, against M01 as amended by glue#258).

The suite carries one phase-5 name, ``test_api_key_scope_narrows_never_widens``.

A first version of that test asserted only the property its name states -- "a scope never widens a
role" -- and **ignoring the scope entirely satisfies that**: measured, with ``_scope_allows``
stubbed to ``return True`` it stayed green. It now narrows a scope to one action and requires the
others to be refused, so it fails on that mutation, and every implementation running the suite gets
the narrowing check rather than only this fake.

What is left here is what a fake-only test may do and a suite test may not: name the mechanism --
``_scope_allows``, the ``targeted`` declaration, ``SCOPED_KEY_OPERATIONS``, the session family
behind an OAuth chain.
"""

from __future__ import annotations

import inspect
import re
from datetime import timedelta
from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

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
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.testing.m01_identity import error_code

from .test_m01_fake import FakeM01Harness

pytestmark = pytest.mark.anyio

ACTIONS = (
    # ``targeted`` is the action's own declaration, not a guess from the call: a scope with
    # ``targets`` refuses a targeted action presented without one.
    ActionSpec(name="run.read", min_role="viewer", shareable=True, reads_only=True, targeted=True),
    ActionSpec(name="run.start", min_role="operator", targeted=True),
    ActionSpec(
        name="workflow.read", min_role="builder", shareable=True, reads_only=True, targeted=True
    ),
    # Declared workspace-level, not left undeclared: ``None`` is refused under a targets scope.
    ActionSpec(name="member.list", min_role="viewer", reads_only=True, targeted=False),
    ActionSpec(name="tenant.settings", min_role="admin", targeted=False),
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


# --- what the first review round found ---------------------------------------------------


async def test_omitting_the_target_does_not_defeat_a_targets_scope(h: FakeM01Harness) -> None:
    """The action declares whether it takes a target; the call does not get to say. Reading it off
    the call let a caller escape the restriction by leaving the target out."""
    key = await _key(
        h, "owner", ApiKeyScope(actions=frozenset({"run.start"}), targets=frozenset({WF}))
    )
    assert await _allows(h, key, "run.start", Target(ref=WF))
    assert not await _allows(h, key, "run.start", None)  # targeted, presented without one


async def test_a_scoped_key_cannot_reach_m1s_own_operations(h: FakeM01Harness) -> None:
    """A scope names declared actions and no M1 operation is one, so a scope can never name them:
    "allowed = role ∩ scope, never wider" makes that a refusal rather than a gap."""
    scoped = await _key(h, "owner", ApiKeyScope(actions=frozenset({"run.read"})))
    assert await error_code(h.fake.list_api_keys(scoped)) == "auth.forbidden"
    assert await error_code(h.fake.revoke_api_key(scoped, "key_whatever")) == "auth.forbidden"
    # and the control: an unscoped admin key of the same role still can
    plain = await _key(h, "owner")
    assert await h.fake.list_api_keys(plain) is not None


async def test_rate_limit_for_still_answers_for_a_scoped_key(h: FakeM01Harness) -> None:
    """M12 asks it *about* the key; refusing it would break the limit lookup the scope needs."""
    scoped = await _key(
        h, "owner", ApiKeyScope(actions=frozenset({"run.read"})), RateLimit(requests_per_minute=30)
    )
    limit = await h.fake.rate_limit_for(scoped)
    assert limit is not None and limit.requests_per_minute == 30


async def test_an_oauth_client_chain_is_refused_by_the_browser_endpoints(
    h: FakeM01Harness,
) -> None:
    """The chain lives in the session estate so M1's revocation reaches it. That is not the same as
    being usable at refreshSession: a client's token must not drive the first-party endpoints."""
    tokens = await _oauth(h)
    assert await error_code(h.fake.refresh_session(tokens.refresh_token)) == "auth.refresh_invalid"
    # and nothing was revoked by that attempt: the client's own refresh still works
    fresh = await h.fake.refresh_oauth_client_session("cli_A", tokens.refresh_token)
    assert fresh.access_token.get_secret_value()


async def test_a_client_session_cannot_issue_another_clients_chain(h: FakeM01Harness) -> None:
    """Only a first-party sign-in authorizes a client, or client A turns its grant into B's."""
    tokens = await _oauth(h)
    client_ctx = h.fake.resolve_bearer(tokens.access_token)
    assert (
        await error_code(h.fake.issue_oauth_client_session(client_ctx, "cli_B")) == "auth.forbidden"
    )


async def test_a_stored_rate_limit_cannot_be_raised_through_the_callers_object(
    h: FakeM01Harness,
) -> None:
    """Frozen, so a limit cannot be moved past the bound createApiKey just checked."""
    limit = RateLimit(requests_per_minute=60)
    scoped = await _key(h, "owner", None, limit)
    with pytest.raises(ValidationError):
        limit.requests_per_minute = 12000  # type: ignore[misc]
    stored = await h.fake.rate_limit_for(scoped)
    assert stored is not None and stored.requests_per_minute == 60


async def test_a_target_that_is_supplied_is_checked_whatever_the_action_declared(
    h: FakeM01Harness,
) -> None:
    """``targeted`` decides what a *missing* target means and nothing else.

    Reading it as "only targeted actions are target-checked" fails **open**, and because it
    defaults to ``False`` that is every action of every module that has not declared one: the
    scope's ``targets`` would be ignored on exactly the calls it was written to constrain.
    """
    key = await _key(
        h,
        "owner",
        ApiKeyScope(actions=frozenset({"member.list"}), targets=frozenset({WF})),
    )
    # member.list declares targeted=False, so with no target the scope's targets do not apply
    assert await _allows(h, key, "member.list", None)
    # but a target handed over is still checked against the set
    assert await _allows(h, key, "member.list", Target(ref=WF))
    assert not await _allows(h, key, "member.list", Target(ref=OTHER_WF))


async def test_an_undeclared_action_is_refused_under_a_targets_scope(h: FakeM01Harness) -> None:
    """``targeted=None`` means the module has not said. Guessing "workspace-level" is the guess
    that widens, so it is refused and the module is told."""
    undeclared = ActionSpec(name="thing.poke", min_role="viewer")
    assert undeclared.targeted is None
    h.fake.declare_actions((*ACTIONS, undeclared))
    key = await _key(
        h, "owner", ApiKeyScope(actions=frozenset({"thing.poke"}), targets=frozenset({WF}))
    )
    assert not await _allows(h, key, "thing.poke", None)
    # a scope naming no targets is unaffected: that is every pre-phase-5 scope
    open_key = await _key(h, "owner", ApiKeyScope(actions=frozenset({"thing.poke"})))
    assert await _allows(h, open_key, "thing.poke", None)


async def test_the_scoped_key_gate_is_on_every_door_not_just_the_admin_ones(
    h: FakeM01Harness,
) -> None:
    """Eleven operations reach the credential row through ``_kinds`` without going through
    ``_admit``, so a gate in ``_admit`` is not on their path at all."""
    scoped = await _key(h, "owner", ApiKeyScope(actions=frozenset({"run.read"})))
    # mint_buyer_api_key and revoke_tenant_credentials_for take the _kinds path, not _admit
    assert await error_code(h.fake.mint_buyer_api_key(scoped, "lc_1")) == "auth.forbidden"
    assert (
        await error_code(h.fake.revoke_tenant_credentials_for(scoped, "lc_1")) == "auth.forbidden"
    )
    # and one that goes through _admit, so the test covers both doors
    assert await error_code(h.fake.list_api_keys(scoped)) == "auth.forbidden"


async def test_an_mcp_clients_session_is_not_a_sign_in(h: FakeM01Harness) -> None:
    """Its access token is a ``session`` credential, so without a gate it reached every session
    operation M1 has: creating keys, changing two-factor settings, operator step-up."""
    tokens = await _oauth(h)
    client_ctx = h.fake.resolve_bearer(tokens.access_token)
    assert (
        await error_code(h.fake.create_api_key(client_ctx, "k", "viewer", None)) == "auth.forbidden"
    )
    assert await error_code(h.fake.require_operator(client_ctx)) == "auth.forbidden"


async def test_a_client_chain_does_not_inherit_the_browsers_step_up(h: FakeM01Harness) -> None:
    """``second_factor_at`` records *when*, and require_operator reads it as recency: copying it
    would hand a long-lived chain a step-up the browser earned, for as long as the chain lives."""
    ctx = await _owner(h)
    # Give the BROWSER sign-in a real step-up, or the assertion below passes for the wrong reason:
    # copying a None teaches nothing. Measured -- without this the mutation that copies the field
    # survives, because both sides are None.
    signed_in = h.fake._families[
        h.fake._credentials[ctx.credential_hash.get_secret_value()].family_id or ""
    ]
    signed_in.second_factor_at = h.fake.now()
    assert signed_in.second_factor_at is not None

    tokens = await h.fake.issue_oauth_client_session(ctx, "cli_A")
    client_ctx = h.fake.resolve_bearer(tokens.access_token)
    row = h.fake._credentials[client_ctx.credential_hash.get_secret_value()]
    family = h.fake._families[row.family_id or ""]
    assert family.client_id == "cli_A"  # it IS a client chain
    assert family.auth_method == signed_in.auth_method  # it DOES inherit how they signed in
    assert family.second_factor_at is None  # and it does NOT inherit the step-up


# --- what the second review round found --------------------------------------------------


async def test_a_client_chain_in_a_two_factor_tenant_can_still_refresh(
    h: FakeM01Harness,
) -> None:
    """The guard against inheriting a step-up must not refuse the state such an install lives in.

    ``second_factor_at`` is not copied, and ``_check_target_factor`` reads that field to ask
    whether the tenant's policy was met at all -- so without a separate fact for the policy, every
    refresh of every client chain in a two-factor workspace raised ``auth.step_up_required``.
    """
    ctx = await _owner(h)
    signed_in = h.fake._families[
        h.fake._credentials[ctx.credential_hash.get_secret_value()].family_id or ""
    ]
    signed_in.second_factor_at = h.fake.now()
    await h.set_tenant("A", require_two_factor=True)
    assert h.fake._requires_factor(signed_in.user_id, h.tenant("A"))

    tokens = await h.fake.issue_oauth_client_session(ctx, "cli_A")
    again = await h.fake.refresh_oauth_client_session("cli_A", tokens.refresh_token)
    assert again.access_token.get_secret_value()  # refresh works

    # and the step-up itself is still NOT inherited
    client_ctx = h.fake.resolve_bearer(again.access_token)
    assert await error_code(h.fake.require_operator(client_ctx)) == "auth.forbidden"


async def test_revoking_kills_the_access_token_too_not_only_the_refresh(
    h: FakeM01Harness,
) -> None:
    """An implementation that stops refresh and leaves the access token good for its remaining
    900 seconds would pass a test that only checks refresh."""
    tokens = await _oauth(h)
    client_ctx = h.fake.resolve_bearer(tokens.access_token)
    assert await _allows(h, client_ctx, "run.read", Target(ref=WF))  # live before
    await h.fake.revoke_oauth_client_session("cli_A", tokens.access_token)
    with pytest.raises(ApiError) as dead:
        h.fake.resolve_bearer(tokens.access_token)  # dead after
    assert dead.value.code == "auth.unauthenticated"


async def test_reuse_kills_the_access_tokens_of_the_chain_it_revokes(
    h: FakeM01Harness,
) -> None:
    """Reuse revokes the chain, and a chain is not only its refresh tokens: both the original and
    the replacement access token must stop authorizing."""
    tokens = await _oauth(h)
    second = await h.fake.refresh_oauth_client_session("cli_A", tokens.refresh_token)
    assert h.fake.resolve_bearer(second.access_token) is not None
    assert (
        await error_code(h.fake.refresh_oauth_client_session("cli_A", tokens.refresh_token))
        == "auth.refresh_reused"
    )
    for token in (tokens.access_token, second.access_token):
        with pytest.raises(ApiError) as dead:
            h.fake.resolve_bearer(token)
        assert dead.value.code == "auth.unauthenticated"


async def test_the_scope_is_asked_of_the_caller_not_of_each_parent_read(
    h: FakeM01Harness,
) -> None:
    """The placement in ``_decide`` owed a test since it was written.

    A scope names the actions the *caller* may attempt. Judging it inside ``_steps_2_to_4`` would
    re-apply it to each parent's ``<parent>.read``, so a key scoped to ``run.read`` on a run
    reached through a shared workflow would be refused for not naming ``workflow.read`` -- which
    such a scope has no reason to name.

    Three measured facts were needed to build it, and two earlier attempts proved only that their
    setup was wrong, an unscoped control being refused exactly the same way:

    * the parent read asks ``workflow.read``, so the key's role must reach its ``min_role`` of
      builder, and stay below admin or step 4 returns early;
    * the share must grant ``workflow.read``, not the action being authorized;
    * an API key's **subject is the key**, not the person who created it, so a share to the
      owner's user id matches nothing.
    """
    owner = await _owner(h)
    run = Target(ref=TargetRef(kind="run", id="run_one"), parents=(WF,))
    await h.fake.register_resource(owner, WF)
    _, value = await h.fake.create_api_key(
        owner,
        "k",
        "builder",
        h.now() + LATE,
        scope=ApiKeyScope(actions=frozenset({"run.read"})),
    )
    key = h.fake.resolve_bearer(value)
    subject = h.fake._credentials[key.credential_hash.get_secret_value()].subject_id
    await h.share(WF, subject, ["workflow.read"])

    # The scope names run.read and nothing else. The parent read must not be asked of it.
    assert await _allows(h, key, "run.read", run)


# --- what the third review round found ---------------------------------------------------


def test_every_allowlisted_operation_accepts_the_kind_it_is_listed_for() -> None:
    """Twice a name was added to one of the two allowlists that the operation does not accept.

    An entry naming an operation whose ``_admit`` kinds exclude that credential kind grants
    nothing and reads as coverage, so the next person cites it. Derived from the source rather
    than restated, so a list and the operations it names cannot drift apart silently.
    """
    source = Path(inspect.getfile(FakeIdentity)).read_text()
    calls = dict(re.findall(r'_(?:admit|kinds)\(ctx, "([a-zA-Z_]+)",? ?(\{[^}]*\})', source))
    for kind, names in (
        ("api_key", FakeIdentity.SCOPED_KEY_OPERATIONS),
        ("session", FakeIdentity.CLIENT_SESSION_OPERATIONS),
    ):
        for name in names:
            assert name in calls, f"{name} is allowlisted for {kind} but is not an operation"
            assert kind in calls[name], (
                f"{name} is allowlisted for {kind}, but it accepts {calls[name]}: "
                "the entry grants nothing and reads as coverage"
            )


async def test_a_client_session_cannot_list_the_users_other_workspaces(
    h: FakeM01Harness,
) -> None:
    """A client grant is for one workspace. listMyMemberships has no tenant filter, so allowing
    it would tell an MCP client which other workspaces its user belongs to."""
    ctx = await _owner(h)
    await h.member("owner@example.com", "B", "owner")  # the same person, a second workspace
    assert len(await h.fake.list_my_memberships(ctx)) == 2  # the browser sees both

    tokens = await h.fake.issue_oauth_client_session(ctx, "cli_A")
    client_ctx = h.fake.resolve_bearer(tokens.access_token)
    assert await error_code(h.fake.list_my_memberships(client_ctx)) == "auth.forbidden"


async def test_allow_all_waives_the_role_rules_and_not_the_scope(h: FakeM01Harness) -> None:
    """A test hook saying "do not model roles" has no business widening a narrowing its holder
    asked for, and permitted_actions would otherwise advertise what the key cannot use."""
    key = await _key(h, "owner", ApiKeyScope(actions=frozenset({"run.read"})))
    h.fake.allow_all()
    assert await _allows(h, key, "run.read", Target(ref=WF))
    assert not await _allows(h, key, "tenant.settings", None)
    assert await h.fake.permitted_actions(key) == frozenset({"run.read"})


async def test_a_malformed_scope_is_refused_before_the_role_ceiling(h: FakeM01Harness) -> None:
    """The other order answers a malformed request with auth.role_too_high, telling the caller
    where their own ceiling is."""
    await h.member("adm@example.com", "A", "admin")
    admin = await h.member_context("adm@example.com", "A")
    assert (
        await error_code(
            h.fake.create_api_key(
                admin, "k", "owner", h.now() + LATE, rate_limit=RateLimit(requests_per_minute=1201)
            )
        )
        == "request.validation"
    )


async def test_rotation_kills_the_old_value(h: FakeM01Harness) -> None:
    """The rotation test checked that the scope carried across; an implementation that never
    revoked the original would have passed it with both values live."""
    ctx = await _owner(h)
    _, old = await h.fake.create_api_key(
        ctx, "k", "owner", h.now() + LATE, scope=ApiKeyScope(actions=frozenset({"run.read"}))
    )
    next(iter(h.fake._api_keys.values())).self_rotating = True
    old_ctx = h.fake.resolve_bearer(old)
    _, new = await h.fake.rotate_current_api_key(old_ctx)
    with pytest.raises(ApiError) as dead:
        h.fake.resolve_bearer(old)  # the original value is dead
    assert dead.value.code == "auth.unauthenticated"
    # and the replacement still carries the scope, read off the credential rather than the view
    assert await _allows(h, h.fake.resolve_bearer(new), "run.read", Target(ref=WF))
    assert not await _allows(h, h.fake.resolve_bearer(new), "tenant.settings", None)


async def test_the_parent_share_is_what_permits_it_negative_control(h: FakeM01Harness) -> None:
    """Control for the parent-read test: an implementation that permitted parent reads
    unconditionally would pass it. Identical setup, without the share."""
    owner = await _owner(h)
    run = Target(ref=TargetRef(kind="run", id="run_one"), parents=(WF,))
    await h.fake.register_resource(owner, WF)
    _, value = await h.fake.create_api_key(
        owner,
        "k",
        "builder",
        h.now() + LATE,
        scope=ApiKeyScope(actions=frozenset({"run.read"})),
    )
    key = h.fake.resolve_bearer(value)
    assert not await _allows(h, key, "run.read", run)  # no share: refused


async def test_no_client_id_does_not_match_a_first_party_family(h: FakeM01Harness) -> None:
    """A first-party family also carries ``client_id is None``, so bare equality let a caller
    passing no client id rotate or revoke the browser's own chain through the OAuth endpoints."""
    await h.member("owner@example.com", "A", "owner")
    session = await h.login("owner@example.com", "A")
    # the browser's own refresh token, presented to the OAuth endpoint with no client id
    assert (
        await error_code(
            h.fake.refresh_oauth_client_session(None, session.refresh_token)  # type: ignore[arg-type]
        )
        == "auth.refresh_invalid"
    )
    # and it is still usable at the endpoint it belongs to: nothing was rotated or revoked
    assert (await h.fake.refresh_session(session.refresh_token)).access_token
