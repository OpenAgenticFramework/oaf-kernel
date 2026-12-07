# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Phase 4 fake additions that no section 7 name covers (oaf-kernel#33, glue#349).

The section 7 names the phase 4 contracts add live in each module's suite and run on its fake
through ``tests/contract/test_mXX_fake.py``. What is here is fake-level: the amendments that add a
door, a purpose or a fake hook without a suite name of their own.
"""

from datetime import timedelta
from typing import Any, cast

import pytest

from contract.test_m03_fake import FakeVaultHarness
from oaf_kernel.contracts.m03_vault import TELEGRAM_BOT_PURPOSE
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m03_vault import api_key, plain

# --- M03: the two chat adapter purposes (P4S-31) -------------------------------------------------


@pytest.fixture
async def vault() -> tuple[FakeVault, FakeVaultHarness]:
    h = FakeVaultHarness()
    fake = FakeVault(clock=lambda: h.now)
    await fake.create_initial_master_key()
    return fake, h


async def _admin(fake: FakeVault, h: FakeVaultHarness) -> Any:
    tenant = new_id("ten")
    await fake.create_tenant_key_for(
        None, fake.plant_lifecycle_row(op="create", tenant=tenant, by="setup")
    )
    return await h.context(tenant, "session", "admin")


async def test_chat_adapter_secret_is_written_only_through_m13s_door(
    vault: tuple[FakeVault, FakeVaultHarness],
) -> None:
    fake, h = vault
    ctx = await _admin(fake, h)
    for module in ("M4", "M5", "M11", "M12"):
        with pytest.raises(ApiError) as refused:
            await fake.for_module(module).create_chat_adapter_secret(
                ctx, "mattermost", api_key("PLANT-mm-token")
            )
        assert refused.value.code == "vault.service_not_allowed", module
    # The public door cannot make one or claim its name.
    for kwargs in (
        {"purpose": cast(Any, "chat_adapter")},
        {"purpose": "general", "name": "chat_adapter:mattermost"},
    ):
        name = kwargs.pop("name", "mine")
        with pytest.raises(ApiError) as public:
            await fake.create_secret(ctx, name, api_key("PLANT"), **kwargs)
        assert public.value.code == "request.validation"
    token = await fake.for_module("M13").create_chat_adapter_secret(
        ctx, "mattermost", api_key("PLANT-mm-token")
    )
    assert token.name == "chat_adapter:mattermost"
    # M4's door does not reach it, and M13's door does not reach a provider key.
    with pytest.raises(ApiError) as other_door:
        await fake.for_module("M4").replace_provider_key_secret(ctx, token.id, api_key("x"))
    assert other_door.value.code == "vault.secret_not_found"
    key = await fake.for_module("M4").create_provider_key_secret(ctx, "prv_1", api_key("sk"))
    with pytest.raises(ApiError) as wrong_purpose:
        await fake.for_module("M13").replace_chat_adapter_secret(ctx, key.id, api_key("x"))
    assert wrong_purpose.value.code == "vault.secret_not_found"
    replaced = await fake.for_module("M13").replace_chat_adapter_secret(
        ctx, token.id, api_key("PLANT-mm-token-2")
    )
    assert replaced.id == token.id
    await fake.for_module("M13").delete_chat_adapter_secret(ctx, token.id)
    assert fake.inspect_secret(ctx.tenant_id, token.id) is None


async def test_chat_adapter_secret_is_hidden_like_a_provider_key(
    vault: tuple[FakeVault, FakeVaultHarness],
) -> None:
    fake, h = vault
    ctx = await _admin(fake, h)
    general = await fake.create_secret(ctx, "general", api_key("PLANT-general"))
    token = await fake.for_module("M13").create_chat_adapter_secret(
        ctx, "mattermost", api_key("PLANT-mm-token")
    )
    listed = await fake.list_secrets(ctx, PageParams())
    assert [s.id for s in listed.items] == [general.id]
    for call in (
        lambda: fake.get_secret_meta(ctx, token.id),
        lambda: fake.update_secret_meta(ctx, token.id, name="n"),
        lambda: fake.replace_secret_value(ctx, token.id, api_key("x")),
        lambda: fake.delete_secret(ctx, token.id),
        lambda: fake.for_module("M4").use_secret(ctx, token.id, "chat_delivery"),
        lambda: fake.for_module("M11").use_secret(ctx, token.id, "chat_delivery"),
    ):
        with pytest.raises(ApiError) as hidden:
            await call()
        assert hidden.value.code == "vault.secret_not_found"
    read = await fake.for_module("M13").use_secret(ctx, token.id, "chat_delivery")
    assert plain(read) == {"api_key": "PLANT-mm-token"}


async def test_telegram_bot_is_an_installation_purpose_m13_reads(
    vault: tuple[FakeVault, FakeVaultHarness],
) -> None:
    fake, h = vault
    operator = await h.context(new_id("ten"), "session", "owner")
    stored = await fake.store_installation_secret(
        operator, "telegram", TELEGRAM_BOT_PURPOSE, api_key("PLANT-tg-token")
    )
    assert plain(await fake.read_installation_secret(stored)) == {"api_key": "PLANT-tg-token"}


# --- M01: only M13's service mints an approval link (oaf-kernel#199, review round 1) -------------


async def test_a_member_cannot_mint_an_admins_approval_link() -> None:
    identity = FakeIdentity()
    tenant = new_id("ten")
    admin = identity.add_user("admin@example.test", "admin")
    member = identity.add_user("viewer@example.test", "viewer")
    identity.add_member(admin, tenant, "admin")
    identity.add_member(member, tenant, "viewer")
    action = new_id("pact")
    soon = identity.now() + timedelta(hours=1)
    # Whatever tenant credential asks, it gets no link, for the admin or for itself.
    for kind, subject in (("session", member), ("api_key", new_id("key")), ("run", new_id("run"))):
        _, ctx = identity.issue(cast(Any, kind), tenant, subject, timedelta(minutes=15))
        assert ctx is not None
        for recipient in (admin, member):
            with pytest.raises(ApiError) as refused:
                await identity.issue_approval_link(ctx, action, recipient, soon)
            assert refused.value.code == "auth.forbidden", (kind, recipient)
    # No other service gets the handle; M13's mints the link inside its delivery.
    with pytest.raises(ApiError) as other_service:
        identity.for_service("M9")
    assert other_service.value.code == "auth.forbidden"
    _, notifier = identity.issue("run", tenant, new_id("run"), timedelta(minutes=15))
    assert notifier is not None
    # The run M9's binding names as the action's owner (oaf-kernel#231).
    identity.bind_pending_action(tenant, action, run_id=notifier.actor.id)
    link = await identity.for_service("M13").issue_approval_link(notifier, action, admin, soon)
    assert identity.resolve_bearer(link).actor.id == admin
