# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The only doors to a transaction (ADR 0010 point 1).

* ``scoped_transaction``: a tenant-scoped transaction for a caller with a credential.
* ``maintenance_transaction``: installation maintenance under the maintenance role (ruling R6).
* ``no_tenant_transaction``: the no-credential operations (ADR 0020 point 4).

Nothing else may call ``set_config('app.`` or open a transaction; ``oaf-lint`` enforces it.
"""

from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar

from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_kernel.context import TenantContext
from oaf_kernel.db.engine import require_kernel_engine, require_transactional
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid

# The credential bound to this call context. ``bind_credential`` binds it for a whole request or
# job; ``scoped_transaction`` binds it while it runs. Anything bound refuses a no-tenant
# transaction.
current_tenant_context: ContextVar[TenantContext | None] = ContextVar(
    "oaf_current_tenant_context", default=None
)

_SET_SCOPE = text(
    "SELECT set_config('app.credential_hash', :h, true), set_config('app.tenant_id', :t, true)"
)
# Session-level, to the empty string: what a connection carries when no scope is active.
CLEAR_SCOPE_SQL = (
    "SELECT set_config('app.credential_hash', '', false), set_config('app.tenant_id', '', false)"
)
_CREDENTIAL_KIND = text("SELECT oaf.current_credential_kind()")


class NoTenantScopeViolation(RuntimeError):
    """A no-credential transaction was opened while a credential is bound to the call context."""


class ScopeSetupError(RuntimeError):
    """Setting the scope failed. Carries the failure's type only: never the statement's values."""


@contextmanager
def bind_credential(ctx: TenantContext) -> Iterator[None]:
    """Bind ``ctx`` to the call context for the whole request or job; reset on exit.

    Entry points (the gateway, the job worker) wrap their handler in this, so a no-credential
    transaction opened anywhere inside it is refused, not only inside a scoped transaction.
    """
    token = current_tenant_context.set(ctx)
    try:
        yield
    finally:
        current_tenant_context.reset(token)


@asynccontextmanager
async def scope_transaction(
    engine: AsyncEngine, credential_hash: SecretStr, tenant_id: str
) -> AsyncIterator[tuple[AsyncConnection, str]]:
    """Open a transaction scoped to a credential hash and tenant, binding no context.

    The one place the scope is set. ``scoped_transaction`` is this plus a bound ``TenantContext``;
    an entry point that must learn who the caller is from the database first (the internal call
    adapter) uses this directly and binds the context it resolves. Yields the connection and the
    kind of credential the database says the hash is. A hash the database does not know for that
    tenant is refused with ``auth.unauthenticated`` before the caller's body can run a query.

    ``engine`` must come from ``oaf_kernel.db.create_engine``. Before the helper sends anything,
    the pool's checkout hook has run its clearing statement (both settings set to the empty string,
    then COMMIT), and the driver may have run its own start-up queries and ``BEGIN``; none of them
    reads or writes data. The first statement the helper itself sends sets the transaction-local
    credential hash and tenant (a UUID); the second asks which kind of credential that is.
    """
    require_kernel_engine(engine)
    tenant = str(to_uuid(tenant_id, "ten"))
    async with engine.begin() as conn:
        await require_transactional(conn)
        failure: str | None = None
        kind = None
        try:
            await conn.execute(_SET_SCOPE, {"h": credential_hash.get_secret_value(), "t": tenant})
            kind = (await conn.execute(_CREDENTIAL_KIND)).scalar_one()
        except Exception as exc:
            failure = type(exc).__name__
        if failure is not None:
            # Raised outside the handler so the original error, whose parameters hold the hash,
            # is neither the cause nor the context.
            raise ScopeSetupError(f"could not set the transaction scope ({failure})")
        if kind is None:
            raise ApiError("auth.unauthenticated", status=401)
        yield conn, str(kind)


@asynccontextmanager
async def scoped_transaction(
    engine: AsyncEngine, ctx: TenantContext
) -> AsyncIterator[AsyncConnection]:
    """Open a transaction scoped to ``ctx``; commit on success, roll back on error.

    ``scope_transaction`` with ``ctx`` bound to the call context for the body. See it for what
    the helper sends and refuses.
    """
    async with scope_transaction(engine, ctx.credential_hash, ctx.tenant_id) as (conn, _kind):
        with bind_credential(ctx):
            yield conn


@asynccontextmanager
async def maintenance_transaction(engine: AsyncEngine) -> AsyncIterator[AsyncConnection]:
    """A transaction with no scope, for installation maintenance (ruling R6).

    ``engine`` must come from ``create_engine``.
    """
    require_kernel_engine(engine)
    async with engine.begin() as conn:
        await require_transactional(conn)
        yield conn


@asynccontextmanager
async def no_tenant_transaction(engine: AsyncEngine) -> AsyncIterator[AsyncConnection]:
    """A transaction with no scope, for operations that carry no credential (ADR 0020 point 4).

    Refused when any credential is bound to this call context, whether by a running scoped
    transaction or by ``bind_credential``. ``engine`` must come from ``create_engine``.
    """
    require_kernel_engine(engine)
    if current_tenant_context.get() is not None:
        raise NoTenantScopeViolation(
            "a no-credential transaction cannot be opened while a credential is bound"
        )
    async with engine.begin() as conn:
        await require_transactional(conn)
        yield conn
