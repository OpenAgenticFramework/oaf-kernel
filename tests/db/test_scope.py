# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import logging

import psycopg
import pytest
from helpers import KNOWN_HASH, TENANT_ID, make_ctx
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from oaf_kernel.context import TenantContext
from oaf_kernel.db import (
    EngineNotSupported,
    NoTenantScopeViolation,
    ScopeSetupError,
    bind_credential,
    create_engine,
    current_tenant_context,
    maintenance_transaction,
    no_tenant_transaction,
    scoped_transaction,
)
from oaf_kernel.db import engine as engine_module
from oaf_kernel.db import scope as scope_module
from oaf_kernel.db.scope import _SET_SCOPE
from oaf_kernel.errors import ApiError

_SETTING = "SELECT current_setting('app.credential_hash', true)"
_TENANT = "SELECT current_setting('app.tenant_id', true)"
SENTINEL = "5ent1nel" * 8


async def both_settings(engine: AsyncEngine) -> tuple[object, object]:
    async with engine.connect() as conn:
        h = (await conn.execute(text(_SETTING))).scalar_one()
        t = (await conn.execute(text(_TENANT))).scalar_one()
    return h, t


def is_empty(value: object) -> bool:
    return value in ("", None)


async def test_scope_set_before_any_other_statement(
    engine: AsyncEngine, ctx: TenantContext, statement_log: list[str]
) -> None:
    async with scoped_transaction(engine, ctx):
        pass
    assert statement_log[0].startswith("SELECT set_config('app.credential_hash'")
    assert "set_config('app.tenant_id'" in statement_log[0]
    assert "oaf.current_credential_kind()" in statement_log[1]


async def test_scope_sets_the_hash_and_the_uuid_inside_the_transaction(
    engine: AsyncEngine, ctx: TenantContext
) -> None:
    async with scoped_transaction(engine, ctx) as conn:
        h = (await conn.execute(text(_SETTING))).scalar_one()
        t = (await conn.execute(text("SELECT current_setting('app.tenant_id', true)"))).scalar_one()
    assert h == KNOWN_HASH
    assert t == "00000000-0000-0000-0000-000000000001"
    assert TENANT_ID.startswith("ten_")


async def test_unknown_credential_refused_before_any_data_query(
    engine: AsyncEngine, ctx_unknown_hash: TenantContext, statement_log: list[str]
) -> None:
    ran = False
    with pytest.raises(ApiError) as e:
        async with scoped_transaction(engine, ctx_unknown_hash):
            ran = True
    assert e.value.code == "auth.unauthenticated"
    assert e.value.status == 401
    assert not ran
    assert len(statement_log) == 2  # the scope and the kind check; nothing else, not even a body


@pytest.fixture
def no_pool_reset(engine: AsyncEngine) -> None:
    """Take the check-in reset away, so only the transaction-local flag can keep scope clean."""
    pool = engine.sync_engine.pool
    event.remove(pool, "reset", engine_module._reset_scope)
    event.remove(pool, "checkout", engine_module._on_checkout)
    event.remove(pool, "connect", engine_module._on_connect)


async def test_scope_is_transaction_local_after_commit(
    engine: AsyncEngine, ctx: TenantContext, no_pool_reset: None
) -> None:
    async with scoped_transaction(engine, ctx):
        pass
    h, t = await both_settings(engine)  # the pool holds one connection: the same session
    assert is_empty(h) and is_empty(t)


async def test_scope_is_cleared_after_a_failed_body_and_rolled_back(
    engine: AsyncEngine, ctx: TenantContext, no_pool_reset: None
) -> None:
    async with maintenance_transaction(engine) as conn:
        await conn.execute(text("CREATE TABLE scratch_r (v int)"))
    try:
        body_ran = False
        with pytest.raises(RuntimeError, match="^boom$"):
            async with scoped_transaction(engine, ctx) as conn:
                body_ran = True
                await conn.execute(text("INSERT INTO scratch_r VALUES (1)"))
                raise RuntimeError("boom")
        assert body_ran  # the failure came from the body, not from setting the scope up
        h, t = await both_settings(engine)
        assert is_empty(h) and is_empty(t)
        async with maintenance_transaction(engine) as conn:
            assert (await conn.execute(text("SELECT count(*) FROM scratch_r"))).scalar_one() == 0
        assert current_tenant_context.get() is None
    finally:
        async with maintenance_transaction(engine) as conn:
            await conn.execute(text("DROP TABLE scratch_r"))


async def test_context_is_visible_only_inside_scope(
    engine: AsyncEngine, ctx: TenantContext
) -> None:
    assert current_tenant_context.get() is None
    async with scoped_transaction(engine, ctx):
        assert current_tenant_context.get() == ctx
    assert current_tenant_context.get() is None


async def test_body_commits_on_success(engine: AsyncEngine, ctx: TenantContext) -> None:
    async with scoped_transaction(engine, ctx) as conn:
        await conn.execute(text("CREATE TABLE IF NOT EXISTS scratch_c (v int)"))
        await conn.execute(text("INSERT INTO scratch_c VALUES (1)"))
    async with maintenance_transaction(engine) as conn:
        assert (await conn.execute(text("SELECT count(*) FROM scratch_c"))).scalar_one() == 1
        await conn.execute(text("DROP TABLE scratch_c"))


async def test_maintenance_transaction_sets_no_scope(
    engine: AsyncEngine, statement_log: list[str]
) -> None:
    async with maintenance_transaction(engine) as conn:
        await conn.execute(text("SELECT 1"))
    assert not any("app." in s for s in statement_log)


async def test_no_tenant_transaction_sets_no_scope(
    engine: AsyncEngine, statement_log: list[str]
) -> None:
    async with no_tenant_transaction(engine) as conn:
        await conn.execute(text("SELECT 1"))
    assert not any("app." in s for s in statement_log)


async def test_no_tenant_transaction_refuses_when_a_credential_is_in_the_call_context(
    engine: AsyncEngine, ctx: TenantContext, statement_log: list[str]
) -> None:
    async with scoped_transaction(engine, ctx):
        before = len(statement_log)
        with pytest.raises(NoTenantScopeViolation):
            async with no_tenant_transaction(engine):
                pytest.fail("the body must not run")
        assert len(statement_log) == before  # refused before touching the database


# ---- the engine factory -------------------------------------------------------------------


async def test_pool_checkin_clears_session_level_scope_values(engine: AsyncEngine) -> None:
    # Only the check-in clearing may act here: a later checkout must not do it for the test.
    pool = engine.sync_engine.pool
    event.remove(pool, "checkout", engine_module._on_checkout)
    event.remove(pool, "connect", engine_module._on_connect)
    async with engine.connect() as conn:  # contaminate the pooled session, committed
        await conn.execute(
            text(
                "SELECT set_config('app.credential_hash', 'stale', false), "
                "set_config('app.tenant_id', 'stale', false)"
            )
        )
        await conn.commit()
        assert (await conn.execute(text(_SETTING))).scalar_one() == "stale"
    h, t = await both_settings(engine)  # same pooled connection, next borrower
    assert is_empty(h) and is_empty(t)


async def test_failed_pool_reset_drops_the_connection(
    engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with engine.connect() as conn:
        pid = (await conn.execute(text("SELECT pg_backend_pid()"))).scalar_one()
    original = scope_module.CLEAR_SCOPE_SQL
    async with engine.connect():
        # checked out already: only the check-in clearing sees the broken statement
        monkeypatch.setattr(scope_module, "CLEAR_SCOPE_SQL", "SELECT not_a_function()")
    monkeypatch.setattr(scope_module, "CLEAR_SCOPE_SQL", original)
    async with engine.connect() as conn:
        assert (await conn.execute(text("SELECT pg_backend_pid()"))).scalar_one() != pid


async def test_engine_not_built_by_the_factory_is_refused(
    stub_db_url: str, ctx: TenantContext
) -> None:
    plain = create_async_engine(stub_db_url.replace("postgresql://", "postgresql+psycopg://"))
    try:
        with pytest.raises(EngineNotSupported):
            async with scoped_transaction(plain, ctx):
                pytest.fail("the body must not run")
        with pytest.raises(EngineNotSupported):
            async with no_tenant_transaction(plain):
                pytest.fail("the body must not run")
        with pytest.raises(EngineNotSupported):
            async with maintenance_transaction(plain):
                pytest.fail("the body must not run")
    finally:
        await plain.dispose()


async def test_a_derived_engine_is_refused(engine: AsyncEngine, ctx: TenantContext) -> None:
    derived = engine.execution_options(isolation_level="AUTOCOMMIT")
    with pytest.raises(EngineNotSupported):
        async with scoped_transaction(derived, ctx):
            pytest.fail("the body must not run")


@pytest.mark.parametrize(
    "kw",
    [
        {"isolation_level": "AUTOCOMMIT"},
        {"isolation_level": "autocommit"},
        {"execution_options": {"isolation_level": "AUTOCOMMIT"}},
        {"hide_parameters": False},
    ],
)
def test_factory_refuses_autocommit_and_visible_parameters(
    stub_db_url: str, kw: dict[str, object]
) -> None:
    with pytest.raises(EngineNotSupported):
        create_engine(stub_db_url, **kw)


async def test_echo_never_logs_the_credential_hash(
    stub_db_url: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, "sqlalchemy.engine")
    eng = create_engine(stub_db_url, echo=True)
    try:
        with pytest.raises(ApiError):
            async with scoped_transaction(eng, make_ctx(SENTINEL)):
                pytest.fail("unknown credential")
    finally:
        await eng.dispose()
    lines = [r.getMessage() for r in caplog.records]
    assert any("set_config('app.credential_hash'" in line for line in lines)  # it did log
    assert not any(SENTINEL in line for line in lines)


async def test_log_capture_would_see_the_hash_on_a_plain_engine(
    stub_db_url: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Negative control for the test above: without hide_parameters the hash is logged."""
    caplog.set_level(logging.DEBUG, "sqlalchemy.engine")
    plain = create_async_engine(
        stub_db_url.replace("postgresql://", "postgresql+psycopg://"), echo=True
    )
    try:
        async with plain.begin() as conn:
            await conn.execute(
                _SET_SCOPE, {"h": SENTINEL, "t": "00000000-0000-0000-0000-000000000001"}
            )
    finally:
        await plain.dispose()
    assert any(SENTINEL in r.getMessage() for r in caplog.records)


async def test_error_in_scope_sql_does_not_carry_the_hash(engine: AsyncEngine) -> None:
    bad = make_ctx(SENTINEL + "\x00")  # a NUL byte cannot be sent to Postgres
    with pytest.raises(ScopeSetupError) as e:
        async with scoped_transaction(engine, bad):
            pytest.fail("the body must not run")
    for text_ in (str(e.value), repr(e.value), repr(e.value.args)):
        assert SENTINEL not in text_
    assert e.value.__cause__ is None and e.value.__context__ is None


# ---- ordering from a cold engine and credential binding -------------------------------------


async def test_cold_engine_sends_the_scope_before_anything_else(
    cold_engine: tuple[AsyncEngine, list[str]], ctx: TenantContext
) -> None:
    eng, log = cold_engine
    async with scoped_transaction(eng, ctx):
        pass
    # Ordering among the statements SQLAlchemy sends: on a brand-new engine its first statement is
    # the scope SELECT. The pool's own clearing statement and the driver's start-up run on raw
    # cursors and are not in this log (see the statement_log fixture).
    assert log[0].startswith("SELECT set_config('app.credential_hash'")
    assert "oaf.current_credential_kind()" in log[1]


async def test_no_tenant_refused_after_scoped_transaction_while_credential_is_bound(
    engine: AsyncEngine, ctx: TenantContext
) -> None:
    with bind_credential(ctx):
        async with scoped_transaction(engine, ctx):
            pass
        assert current_tenant_context.get() == ctx  # still bound after the transaction
        with pytest.raises(NoTenantScopeViolation):
            async with no_tenant_transaction(engine):
                pytest.fail("the body must not run")
    assert current_tenant_context.get() is None
    async with no_tenant_transaction(engine) as conn:  # bound only for the handler's duration
        await conn.execute(text("SELECT 1"))


async def test_server_side_defaults_for_app_settings_never_reach_a_borrower(
    server_default_role_url: str, ctx: TenantContext
) -> None:
    plain = create_async_engine(
        server_default_role_url.replace("postgresql://", "postgresql+psycopg://")
    )
    try:  # negative control: this role really does start with the defaults
        async with plain.connect() as conn:
            assert (await conn.execute(text(_TENANT))).scalar_one() == "srvdefault"
    finally:
        await plain.dispose()
    eng = create_engine(server_default_role_url, pool_size=1, max_overflow=0)
    try:
        h, t = await both_settings(eng)  # first borrower, fresh connection
        assert is_empty(h) and is_empty(t)
        async with scoped_transaction(eng, ctx) as conn:
            assert (await conn.execute(text(_SETTING))).scalar_one() == KNOWN_HASH
        h, t = await both_settings(eng)  # next borrower, the same connection after a commit
        assert is_empty(h) and is_empty(t)
        body_ran = False
        with pytest.raises(RuntimeError, match="^boom$"):
            async with scoped_transaction(eng, ctx):
                body_ran = True
                raise RuntimeError("boom")
        assert body_ran
        h, t = await both_settings(eng)  # and after a rollback
        assert is_empty(h) and is_empty(t)
        async with no_tenant_transaction(eng) as conn:
            assert is_empty((await conn.execute(text(_SETTING))).scalar_one())
    finally:
        await eng.dispose()


@pytest.mark.parametrize(
    "kw",
    [
        {"connect_args": {"options": "-c app.tenant_id=x"}},
        {"connect_args": {"options": "-c APP.credential_hash=x"}},
        {"connect_args": {"options": "--app.tenant_id=x"}},
        {"connect_args": {"autocommit": True}},
    ],
)
def test_factory_refuses_connect_options_that_set_app_or_autocommit(
    stub_db_url: str, kw: dict[str, object]
) -> None:
    with pytest.raises(EngineNotSupported):
        create_engine(stub_db_url, **kw)


def test_factory_refuses_url_options_that_set_app(stub_db_url: str) -> None:
    with pytest.raises(EngineNotSupported):
        create_engine(stub_db_url + "?options=-c%20app.tenant_id%3Dx")


async def test_helpers_refuse_a_connection_that_became_autocommit(
    stub_db_url: str, ctx: TenantContext
) -> None:
    eng = create_engine(stub_db_url)
    try:
        eng.sync_engine.update_execution_options(isolation_level="AUTOCOMMIT")
        for opener in (
            lambda: scoped_transaction(eng, ctx),
            lambda: maintenance_transaction(eng),
            lambda: no_tenant_transaction(eng),
        ):
            with pytest.raises(EngineNotSupported):
                async with opener():
                    pytest.fail("the body must not run")
    finally:
        await eng.dispose()


@pytest.mark.parametrize("only", ["connect", "checkout", "checkin"])
async def test_each_clearing_point_works_on_its_own(
    only: str, server_default_role_url: str, stub_db_url: str
) -> None:
    url = server_default_role_url if only == "connect" else stub_db_url
    eng = create_engine(url, pool_size=1, max_overflow=0)
    try:
        pool = eng.sync_engine.pool
        listeners = {
            "connect": engine_module._on_connect,
            "checkout": engine_module._on_checkout,
            "checkin": engine_module._reset_scope,
        }
        for name, fn in listeners.items():
            if name != only:
                event.remove(pool, "reset" if name == "checkin" else name, fn)
        if only != "connect":
            async with eng.connect() as conn:  # contaminate, committed
                await conn.execute(
                    text(
                        "SELECT set_config('app.credential_hash', 'stale', false), "
                        "set_config('app.tenant_id', 'stale', false)"
                    )
                )
                await conn.commit()
        h, t = await both_settings(eng)
        assert is_empty(h) and is_empty(t)
    finally:
        await eng.dispose()


@pytest.mark.parametrize(
    "factory",
    [
        psycopg.AsyncClientCursor,
        psycopg.ClientCursor,
        type("Sub", (psycopg.AsyncClientCursor,), {}),
        "not a class",
    ],
)
def test_factory_refuses_client_binding_cursors(stub_db_url: str, factory: object) -> None:
    with pytest.raises(EngineNotSupported):
        create_engine(stub_db_url, connect_args={"cursor_factory": factory})


async def test_factory_accepts_the_default_server_binding_cursor(
    stub_db_url: str, ctx: TenantContext
) -> None:
    eng = create_engine(stub_db_url)
    try:
        async with scoped_transaction(eng, ctx):
            pass
    finally:
        await eng.dispose()
    eng = create_engine(stub_db_url, connect_args={"cursor_factory": psycopg.AsyncRawCursor})
    await eng.dispose()


async def test_helpers_refuse_a_connection_that_binds_client_side(
    stub_db_url: str, ctx: TenantContext
) -> None:
    eng = create_engine(stub_db_url)

    @event.listens_for(eng.sync_engine.pool, "connect")
    def _switch(dbapi_connection: object, record: object) -> None:
        dbapi_connection.driver_connection.cursor_factory = psycopg.AsyncClientCursor  # type: ignore[attr-defined]

    try:
        with pytest.raises(EngineNotSupported):
            async with scoped_transaction(eng, ctx):
                pytest.fail("the body must not run")
    finally:
        await eng.dispose()
