# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The one engine factory. The transaction helpers take only engines built here.

An engine built here
* never shows bound parameters in logs or errors (``hide_parameters``): the scope statement carries
  the credential hash as a parameter;
* is never autocommit (isolation options and ``connect_args`` are checked here, and the helpers
  check the live connection again), so a transaction-local setting has a transaction to be local to;
* refuses connect options that set ``app.*`` and client-side binding cursors (psycopg's
  ``ClientCursor``/``AsyncClientCursor`` and subclasses), which would put the credential hash
  into the SQL text itself; parameters stay server-side bound;
* explicitly sets ``app.credential_hash`` and ``app.tenant_id`` to the empty string, at session
  level, when a connection is opened, when it is checked out and when it is checked in. That
  overrides whatever the server would apply by default (``ALTER ROLE ... SET``, database defaults)
  and whatever an earlier borrower left behind. If the statement fails the connection is dropped.
  A caller that sets either value at session level inside its own checkout is not undone until
  check-in; only ``scoped_transaction`` is supposed to touch them, and ``oaf-lint`` enforces that.
"""

import weakref
from typing import Any

import psycopg
from sqlalchemy import event
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DisconnectionError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine
from sqlalchemy.pool import ConnectionPoolEntry, PoolResetState

_built: weakref.WeakSet[Engine] = weakref.WeakSet()


class EngineNotSupported(ValueError):
    """An engine was built, or configured, in a way the transaction helpers cannot trust."""


def _clear_scope(dbapi_connection: Any) -> None:
    from oaf_kernel.db.scope import CLEAR_SCOPE_SQL  # scope imports this module

    cursor = dbapi_connection.cursor()
    try:
        cursor.execute(CLEAR_SCOPE_SQL)
    finally:
        cursor.close()
    dbapi_connection.commit()


def _on_connect(dbapi_connection: Any, connection_record: ConnectionPoolEntry) -> None:
    _clear_scope(dbapi_connection)


def _on_checkout(
    dbapi_connection: Any, connection_record: ConnectionPoolEntry, connection_proxy: Any
) -> None:
    try:
        _clear_scope(dbapi_connection)
    except Exception as exc:
        raise DisconnectionError("could not clear the scope settings") from exc


def _reset_scope(
    dbapi_connection: Any, connection_record: ConnectionPoolEntry, reset_state: PoolResetState
) -> None:
    """Pool check-in: end any transaction, then clear the scope settings again."""
    if reset_state.terminate_only:
        return
    try:
        dbapi_connection.rollback()
        _clear_scope(dbapi_connection)
    except Exception as exc:
        connection_record.invalidate(exc)


def _refuse_app_settings(options: object, where: str) -> None:
    if isinstance(options, str) and "app." in options.lower():
        raise EngineNotSupported(f"{where} may not name app.* settings")


_CLIENT_BINDING_CURSORS = (psycopg.ClientCursor, psycopg.AsyncClientCursor)


def _binds_client_side(cursor_factory: object) -> bool:
    """True unless ``cursor_factory`` is unset or a class that binds parameters on the server."""
    if cursor_factory is None:
        return False
    return not isinstance(cursor_factory, type) or issubclass(
        cursor_factory, _CLIENT_BINDING_CURSORS
    )


def create_engine(url: str, **kw: Any) -> AsyncEngine:
    """Build an async engine for the transaction helpers (psycopg 3; ``postgresql://`` works)."""
    execution_options = kw.get("execution_options") or {}
    for isolation in (kw.get("isolation_level"), execution_options.get("isolation_level")):
        if isinstance(isolation, str) and isolation.upper().replace(" ", "_") == "AUTOCOMMIT":
            raise EngineNotSupported("an AUTOCOMMIT engine cannot hold a transaction-local scope")
    if kw.get("hide_parameters") is False:
        raise EngineNotSupported("hide_parameters cannot be turned off: parameters carry the scope")
    connect_args = kw.get("connect_args") or {}
    if connect_args.get("autocommit"):
        raise EngineNotSupported("connect_args autocommit cannot hold a transaction-local scope")
    if _binds_client_side(connect_args.get("cursor_factory")):
        raise EngineNotSupported("client-side binding cursors would put the hash in the SQL text")
    _refuse_app_settings(connect_args.get("options"), "connect_args options")
    parsed = make_url(url)
    _refuse_app_settings(parsed.query.get("options"), "the URL options")
    if parsed.drivername in ("postgresql", "postgres"):
        parsed = parsed.set(drivername="postgresql+psycopg")
    engine = create_async_engine(parsed, **{**kw, "hide_parameters": True})
    pool = engine.sync_engine.pool
    event.listen(pool, "connect", _on_connect)
    event.listen(pool, "checkout", _on_checkout)
    event.listen(pool, "reset", _reset_scope)
    _built.add(engine.sync_engine)
    return engine


def require_kernel_engine(engine: AsyncEngine) -> None:
    """Raise ``EngineNotSupported`` unless ``engine`` came from ``create_engine``."""
    if engine.sync_engine not in _built:
        raise EngineNotSupported("build the engine with oaf_kernel.db.create_engine")


async def require_transactional(conn: AsyncConnection) -> None:
    """Raise unless the live connection is in transaction mode (no driver or SQLAlchemy autocommit).

    Reads the driver's flag and the connection's isolation option; sends no SQL.
    """
    raw = await conn.get_raw_connection()
    sync = conn.sync_connection
    isolation = sync.get_execution_options().get("isolation_level") if sync is not None else None
    autocommit = bool(getattr(raw.driver_connection, "autocommit", False))
    if _binds_client_side(getattr(raw.driver_connection, "cursor_factory", None)):
        raise EngineNotSupported("the connection binds parameters client-side")
    if autocommit or (isinstance(isolation, str) and isolation.upper() == "AUTOCOMMIT"):
        raise EngineNotSupported("the connection is in autocommit mode")
