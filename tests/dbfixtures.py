# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Database fixtures, loaded as a plugin by tests/conftest.py: a throwaway database per session.

The real ``oaf.current_credential_kind()`` and ``oaf.verify_service_token(text)`` are built in
``oaf-api``. The stubs model the part of their contracts the kernel relies on: the kind is
returned only when the credential hash and the transaction's tenant belong together (a hash paired
with another tenant gives NULL, as ``current_tenant()`` being NULL does), and a service name only
for a known token. The stub ``oaf.current_tenant()`` returns the tenant under the same rule.
Expiry, revocation and grants are not modelled.
"""

import os
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import psycopg
import pytest
from helpers import (
    KNOWN_HASH,
    SERVICE_TOKENS,
    TENANT_B_HASH,
    TENANT_B_ID,
    TENANT_ID,
    TOKEN_HASH_BY_KIND,
)
from sqlalchemy import event
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_kernel.db import create_engine
from oaf_kernel.ids import to_uuid
from oaf_kernel.internal.idempotency import idempotency_tables_sql

_STUB = """
CREATE SCHEMA oaf;
CREATE TABLE oaf.stub_credentials (
  hash text PRIMARY KEY, kind text NOT NULL, tenant_id text NOT NULL
);
CREATE FUNCTION oaf.current_credential_kind() RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $$
BEGIN
  RETURN (SELECT c.kind FROM oaf.stub_credentials c
          WHERE c.hash = current_setting('app.credential_hash', true)
            AND c.tenant_id = current_setting('app.tenant_id', true));
END $$;
CREATE FUNCTION oaf.current_tenant() RETURNS uuid
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $$
BEGIN
  RETURN (SELECT c.tenant_id::uuid FROM oaf.stub_credentials c
          WHERE c.hash = current_setting('app.credential_hash', true)
            AND c.tenant_id = current_setting('app.tenant_id', true));
END $$;
CREATE TABLE oaf.stub_service_tokens (token text PRIMARY KEY, service text NOT NULL);
CREATE FUNCTION oaf.verify_service_token(p_token text) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $$
BEGIN
  RETURN (SELECT t.service FROM oaf.stub_service_tokens t WHERE t.token = p_token);
END $$;
"""


@pytest.fixture(scope="session")
def admin_url() -> str:
    url = os.environ.get("OAF_TEST_DATABASE_URL")
    if url:
        return url
    if os.environ.get("CI") == "true":
        pytest.fail("OAF_TEST_DATABASE_URL is not set but CI=true: database tests must run in CI")
    pytest.skip("OAF_TEST_DATABASE_URL is not set; database tests need a Postgres 16")


def _url_for(admin: str, database: str) -> str:
    return make_url(admin).set(database=database).render_as_string(hide_password=False)


def _create_database(admin: str) -> str:
    name = f"oaf_kernel_test_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
    return name


def _drop_database(admin: str, name: str) -> None:
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture(scope="session")
def stub_db_url(admin_url: str) -> Iterator[str]:
    name = _create_database(admin_url)
    url = _url_for(admin_url, name)
    try:
        with psycopg.connect(url, autocommit=True) as conn:
            conn.execute(_STUB)
            tenant = str(to_uuid(TENANT_ID, "ten"))
            tenant_b = str(to_uuid(TENANT_B_ID, "ten"))
            insert = "INSERT INTO oaf.stub_credentials VALUES (%s, %s, %s)"
            conn.execute(insert, (KNOWN_HASH, "session", tenant))
            conn.execute(insert, (TENANT_B_HASH, "session", tenant_b))
            for kind, hash_ in TOKEN_HASH_BY_KIND.items():
                conn.execute(insert, (hash_, kind, tenant))
            for token, service in SERVICE_TOKENS.items():
                conn.execute(
                    "INSERT INTO oaf.stub_service_tokens VALUES (%s, %s)", (token, service)
                )
        yield url
    finally:
        _drop_database(admin_url, name)


@pytest.fixture
def server_default_role_url(admin_url: str, stub_db_url: str) -> Iterator[str]:
    """A login role whose server-side defaults set app.* (ALTER ROLE ... SET), on the stub db."""
    role = f"oaf_t_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(admin_url, autocommit=True) as conn:
        conn.execute(f"CREATE ROLE {role} LOGIN PASSWORD 'pw'")
        conn.execute(f"ALTER ROLE {role} SET app.tenant_id = 'srvdefault'")
        conn.execute(f"ALTER ROLE {role} SET app.credential_hash = 'srvdefault'")
    try:
        with psycopg.connect(stub_db_url, autocommit=True) as conn:
            conn.execute(f"GRANT USAGE ON SCHEMA oaf TO {role}")
            conn.execute(f"GRANT SELECT ON oaf.stub_credentials TO {role}")
            conn.execute(f"GRANT EXECUTE ON FUNCTION oaf.current_credential_kind() TO {role}")
        yield (
            make_url(stub_db_url)
            .set(username=role, password="pw")
            .render_as_string(hide_password=False)
        )
    finally:
        with psycopg.connect(stub_db_url, autocommit=True) as conn:
            conn.execute(f"DROP OWNED BY {role}")
        with psycopg.connect(admin_url, autocommit=True) as conn:
            conn.execute(f"DROP ROLE IF EXISTS {role}")


@pytest.fixture
def db_url(admin_url: str) -> Iterator[str]:
    """A fresh empty database for one test (migration tests)."""
    name = _create_database(admin_url)
    try:
        yield _url_for(admin_url, name)
    finally:
        _drop_database(admin_url, name)


def _record(engine: AsyncEngine) -> list[str]:
    log: list[str] = []

    @event.listens_for(engine.sync_engine, "before_cursor_execute")
    def _on_execute(conn: Any, cursor: Any, statement: str, *rest: Any) -> None:
        log.append(statement)

    return log


@pytest.fixture
async def engine(stub_db_url: str) -> AsyncIterator[AsyncEngine]:
    # One pooled connection, so a value leaked to the pool would be seen by the next borrower.
    eng = create_engine(stub_db_url, pool_size=1, max_overflow=0)
    try:
        yield eng
    finally:
        await eng.dispose()


@pytest.fixture
async def statement_log(engine: AsyncEngine) -> list[str]:
    """The SQL SQLAlchemy sends, in order, from a warmed connection.

    Recorded from ``before_cursor_execute``: statements run on a raw DBAPI cursor (the pool's own
    start-up and clean-up) bypass this event and are not in the log.
    """
    async with engine.connect():
        pass
    return _record(engine)


@pytest.fixture
async def cold_engine(stub_db_url: str) -> AsyncIterator[tuple[AsyncEngine, list[str]]]:
    """A brand-new engine and its log, recording from before its first connection."""
    eng = create_engine(stub_db_url, pool_size=1, max_overflow=0)
    try:
        yield eng, _record(eng)
    finally:
        await eng.dispose()


@pytest.fixture
def idempotency_login(admin_url: str, stub_db_url: str) -> Iterator[str]:
    """A callee's own service login, like ``oaf_app``: no superuser, no BYPASSRLS, owns nothing."""
    role = f"oaf_t_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(admin_url, autocommit=True) as conn:
        conn.execute(f"CREATE ROLE {role} LOGIN PASSWORD 'pw' NOSUPERUSER NOBYPASSRLS")
    with psycopg.connect(stub_db_url, autocommit=True) as conn:
        conn.execute(f"GRANT USAGE ON SCHEMA oaf TO {role}")
        conn.execute(f"GRANT SELECT ON oaf.stub_credentials, oaf.stub_service_tokens TO {role}")
    try:
        yield role
    finally:
        with psycopg.connect(stub_db_url, autocommit=True) as conn:
            conn.execute(f"DROP OWNED BY {role}")
        with psycopg.connect(admin_url, autocommit=True) as conn:
            conn.execute(f"DROP ROLE IF EXISTS {role}")


@pytest.fixture
def idempotency_schema(stub_db_url: str, idempotency_login: str) -> Iterator[str]:
    """A fresh callee schema on the stub db holding the kernel helper's two tables, as written,
    granted to ``idempotency_login``."""
    schema = f"m99_t{uuid.uuid4().hex[:10]}"
    with psycopg.connect(stub_db_url, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
        conn.execute(f"GRANT USAGE ON SCHEMA {schema} TO {idempotency_login}")
        for statement in idempotency_tables_sql(schema, idempotency_login):
            conn.execute(statement)
    try:
        yield schema
    finally:
        with psycopg.connect(stub_db_url, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")
