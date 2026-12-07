# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-migrate``: the one-shot migration runner (ADR 0010).

``upgrade --module <schema> --migrations <package>`` applies one module's Alembic revisions with a
per-module version table in the module's own schema.

* **Direct endpoint required.** The database URL must name a direct, non-pooled Postgres endpoint
  (not PgBouncer in transaction mode): the advisory lock is a session lock, and a pooler can hand
  the session to someone else. This is a deployment requirement; the runner only has a tripwire
  for the common pooler case after taking the lock, and cannot prove the endpoint is direct.
* **One session does everything.** The session advisory lock, every migration and the guard run on
  the same connection, so losing the lock (the session ending) also ends the work. Two migrators
  serialise on the lock; each migration has a ``lock_timeout`` so one stuck behind another session's
  lock fails loudly instead of queueing forever.
* **Guard.** After the upgrade, still holding the lock, the ``guard`` hook (entry-point group
  ``oaf_kernel.migrate_hooks``, supplied by ``oaf-api``) checks live coverage; a failure exits
  non-zero. With no guard installed the run is refused unless ``--no-guard`` is given.

``bootstrap`` is supplied by ``oaf-api`` through the same entry-point group.
"""

import argparse
import importlib
import os
import re
import sys
from collections.abc import Callable, Sequence
from importlib.metadata import entry_points
from pathlib import Path

import sqlalchemy as sa
from alembic import op
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.pool import NullPool

HOOK_GROUP = "oaf_kernel.migrate_hooks"
MIGRATION_LOCK_TIMEOUT = "5s"
DEFAULT_LOCK_WAIT = "300s"
DRYRUN_PREFIX = "oaf_dryrun_"
_MODULE = re.compile(r"oaf|m\d{2}_[a-z0-9_]+")
_LOCK_TIMEOUT = re.compile(r"\d+(ms|s|min)")


# A tripwire, not proof: catches the common pooler case (the lock is not held by the backend this
# connection is on). It cannot prove a direct session; that is a deployment requirement.
_LOCK_HELD_SQL = (
    "SELECT count(*) FROM pg_locks WHERE pid = pg_backend_pid() "
    "AND locktype = 'advisory' AND granted"
)
MAX_IDENTIFIER_BYTES = 63  # PostgreSQL truncates longer identifiers silently


class MigrateError(Exception):
    """A migration run failed; the message is for the operator."""


def _sync_url(url: str) -> sa.URL:
    parsed = make_url(url)
    if parsed.drivername in ("postgresql", "postgres"):
        parsed = parsed.set(drivername="postgresql+psycopg")
    return parsed


def drop_leftover_dryrun_databases(url: sa.URL) -> list[str]:
    """Drop leftover ``oaf_dryrun_*`` databases this login may drop; return their names.

    Skipped without failing the upgrade: the database ``url`` is attached to, databases owned by a
    role the login is not a member of (the dry-run tool cleans up its own), and any drop the server
    refuses (in use, no permission); a refused drop leaves a one-line note on stderr.
    """
    engine = sa.create_engine(url, isolation_level="AUTOCOMMIT", poolclass=NullPool)
    dropped: list[str] = []
    try:
        with engine.connect() as conn:
            names = (
                conn.execute(
                    sa.text(
                        "SELECT datname FROM pg_database WHERE datname LIKE :p "
                        "AND pg_has_role(current_user, datdba, 'MEMBER')"
                    ),
                    {"p": DRYRUN_PREFIX.replace("_", r"\_") + "%"},
                )
                .scalars()
                .all()
            )
            for name in names:
                if name == url.database:
                    continue  # the dry run's own target: its orchestrator drops it when done
                quoted = conn.dialect.identifier_preparer.quote_identifier(name)
                try:
                    conn.execute(sa.text(f"DROP DATABASE IF EXISTS {quoted} WITH (FORCE)"))
                except sa.exc.DBAPIError as exc:
                    print(
                        f"oaf-migrate: left dry-run database {name} in place "
                        f"({type(exc.orig).__name__})",
                        file=sys.stderr,
                    )
                    continue
                dropped.append(name)
    finally:
        engine.dispose()
    return dropped


def _with_revision_lock_timeout(script: ScriptDirectory) -> None:
    """Make every revision start with ``SET lock_timeout``, whatever an earlier one set."""

    def wrap(inner: Callable[[], object]) -> Callable[[], object]:
        def upgrade() -> object:
            op.execute(f"SET lock_timeout = '{MIGRATION_LOCK_TIMEOUT}'")
            return inner()

        return upgrade

    for rev in script.walk_revisions():
        module = rev.module
        module.__dict__["upgrade"] = wrap(module.__dict__["upgrade"])


def _migrations_dir(package: str) -> Path:
    module = importlib.import_module(package)
    locations = list(getattr(module, "__path__", []))
    if not locations:
        raise MigrateError(f"{package!r} is not a package")
    versions = Path(locations[0]) / "versions"
    if not versions.is_dir():
        raise MigrateError(f"{package!r} has no versions/ directory")
    return Path(locations[0])


def _run(
    conn: Connection,
    module: str,
    script: ScriptDirectory,
    guard: Callable[[Connection, str], object] | None,
) -> None:
    conn.execute(sa.text(f"SET lock_timeout = '{MIGRATION_LOCK_TIMEOUT}'"))
    conn.execute(sa.text(f'CREATE SCHEMA IF NOT EXISTS "{module}"'))
    conn.commit()

    def upgrade(rev: object, context: MigrationContext) -> list[object]:
        return script._upgrade_revs("heads", rev)  # type: ignore[arg-type,return-value]

    mc = MigrationContext.configure(
        conn,
        opts={
            "script": script,
            "fn": upgrade,
            "version_table": "alembic_version",
            "version_table_schema": module,
            "transaction_per_migration": True,
        },
    )
    with Operations.context(mc):
        mc.run_migrations()
    conn.commit()
    if guard is not None:
        guard(conn, module)
        conn.rollback()


def upgrade(
    module: str,
    migrations: str,
    url: str,
    lock_wait: str = DEFAULT_LOCK_WAIT,
    guard: Callable[[Connection, str], object] | None = None,
) -> None:
    """Upgrade one module. ``guard(connection, module)`` runs under the lock and raises to fail."""
    if not _MODULE.fullmatch(module):
        raise MigrateError(f"{module!r} is not a module schema name (oaf or m<NN>_<name>)")
    # The version table lives in the module schema; its own name is fixed and short.
    if len(module.encode()) > MAX_IDENTIFIER_BYTES:
        raise MigrateError(
            f"module name {module[:20]!r}… is longer than {MAX_IDENTIFIER_BYTES} bytes, so its "
            "schema name would be truncated and could collide with another module's"
        )
    if not _LOCK_TIMEOUT.fullmatch(lock_wait):
        raise MigrateError(f"bad --lock-wait {lock_wait!r}; use e.g. 300s")
    script = ScriptDirectory(str(_migrations_dir(migrations)), version_locations=None)
    _with_revision_lock_timeout(script)
    sync = _sync_url(url)
    drop_leftover_dryrun_databases(sync)
    engine = sa.create_engine(sync, poolclass=NullPool)
    try:
        with engine.connect() as conn:
            conn.execute(sa.text(f"SET lock_timeout = '{lock_wait}'"))
            conn.execute(
                sa.text("SELECT pg_advisory_lock(hashtext(:k))"), {"k": f"oaf-migrate:{module}"}
            )
            conn.commit()
            if conn.execute(sa.text(_LOCK_HELD_SQL)).scalar_one() < 1:
                raise MigrateError(
                    "the connection is not a direct session (pooler?); "
                    "use a direct, non-pooled endpoint"
                )
            # No explicit unlock: the lock lives exactly as long as this session.
            _run(conn, module, script, guard)
    finally:
        engine.dispose()


def _find_hook(name: str) -> Callable[..., object] | None:
    found = list(entry_points(group=HOOK_GROUP, name=name))
    if not found:
        return None
    hook: Callable[..., object] = found[0].load()
    return hook


def _find_bootstrap_hook() -> Callable[[list[str]], int | None] | None:
    return _find_hook("bootstrap")  # type: ignore[return-value]


def _find_guard_hook() -> Callable[[Connection, str], object] | None:
    return _find_hook("guard")


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["bootstrap"]:
        hook = _find_bootstrap_hook()
        if hook is None:
            print(
                "oaf-migrate bootstrap: no hook installed. The bootstrap step is supplied by "
                f"oaf-api through the {HOOK_GROUP!r} entry-point group; install oaf-api.",
                file=sys.stderr,
            )
            return 2
        return int(hook(args[1:]) or 0)

    parser = argparse.ArgumentParser(prog="oaf-migrate")
    sub = parser.add_subparsers(dest="command", required=True)
    up = sub.add_parser("upgrade", help="apply one module's migrations")
    up.add_argument("--module", required=True)
    up.add_argument("--migrations", required=True, help="importable package holding versions/")
    up.add_argument(
        "--database-url",
        default=os.environ.get("OAF_DATABASE_URL"),
        help="a DIRECT, non-pooled Postgres endpoint (a deployment requirement; "
        "a transaction-mode pooler breaks the session advisory lock). "
        "Default: $OAF_DATABASE_URL",
    )
    up.add_argument("--lock-wait", default=DEFAULT_LOCK_WAIT)
    up.add_argument(
        "--no-guard",
        action="store_true",
        help="run without the post-upgrade coverage guard (refused if none is installed)",
    )
    sub.add_parser("bootstrap", help="supplied by oaf-api")
    ns = parser.parse_args(args)
    if not ns.database_url:
        print("oaf-migrate: set --database-url or OAF_DATABASE_URL", file=sys.stderr)
        return 2
    guard = None
    if not ns.no_guard:
        guard = _find_guard_hook()
        if guard is None:
            print(
                "oaf-migrate: no guard hook installed (entry point 'guard' in "
                f"{HOOK_GROUP!r}, supplied by oaf-api); nothing was migrated. "
                "Pass --no-guard to run without it.",
                file=sys.stderr,
            )
            return 2
    try:
        upgrade(ns.module, ns.migrations, ns.database_url, ns.lock_wait, guard)
    except Exception as exc:
        print(f"oaf-migrate: upgrade of {ns.module} failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
