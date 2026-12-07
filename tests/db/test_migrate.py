# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-migrate`` runs as real subprocesses against a real database."""

import os
import subprocess
import sys
import textwrap
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import psycopg
import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from oaf_kernel.db import migrate

MODULE = "m01_identity"


def write_migrations(root: Path, package: str, versions: dict[str, str]) -> None:
    pkg = root / package
    (pkg / "versions").mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    prev = "None"
    for i, (name, body) in enumerate(versions.items(), start=1):
        rev = f"{i:04d}"
        (pkg / "versions" / f"{rev}_{name}.py").write_text(
            textwrap.dedent(
                f"""
                from alembic import op

                revision = "{rev}"
                down_revision = {prev if prev == "None" else repr(prev)}
                branch_labels = None
                depends_on = None


                def upgrade() -> None:
                """
            )
            + textwrap.indent(textwrap.dedent(body), "    ")
            + "\n"
        )
        prev = rev


def run_migrate(
    db_url: str, root: Path, package: str, *args: str, module: str = MODULE, guard: bool = False
) -> subprocess.Popen[str]:
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join([str(root), os.environ.get("PYTHONPATH", "")]),
        "OAF_DATABASE_URL": db_url,
    }
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "oaf_kernel.db.migrate",
            "upgrade",
            "--module",
            module,
            "--migrations",
            package,
            *args,
            *([] if guard else ["--no-guard"]),
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def query(db_url: str, sql: str) -> list[tuple[object, ...]]:
    with psycopg.connect(db_url, autocommit=True) as conn:
        return conn.execute(sql).fetchall()  # type: ignore[arg-type]


def test_upgrade_applies_and_records_version_in_the_module_schema(
    db_url: str, tmp_path: Path
) -> None:
    write_migrations(
        tmp_path,
        "mig_basic",
        {"one": f'op.execute("CREATE TABLE {MODULE}.t (id int)")'},
    )
    p = run_migrate(db_url, tmp_path, "mig_basic")
    out, _ = p.communicate(timeout=60)
    assert p.returncode == 0, out
    assert query(db_url, f"SELECT version_num FROM {MODULE}.alembic_version") == [("0001",)]
    assert query(db_url, f"SELECT count(*) FROM {MODULE}.t") == [(0,)]
    # idempotent: a second run is a no-op
    p = run_migrate(db_url, tmp_path, "mig_basic")
    out, _ = p.communicate(timeout=60)
    assert p.returncode == 0, out


def test_failing_migration_exits_non_zero(db_url: str, tmp_path: Path) -> None:
    write_migrations(tmp_path, "mig_bad", {"bad": 'op.execute("SELECT 1/0")'})
    p = run_migrate(db_url, tmp_path, "mig_bad")
    out, _ = p.communicate(timeout=60)
    assert p.returncode != 0
    assert "division by zero" in out


LOCK_KEY = (
    "SELECT hashtext('oaf-migrate:" + MODULE + "')::bigint & 4294967295"
)  # the low 32 bits: pg_locks.objid of the runner's advisory lock


def lock_rows(db_url: str, granted: bool) -> list[tuple[object, ...]]:
    """Backends holding (or waiting on) this module's migrate lock in this database."""
    return query(
        db_url,
        f"SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted = {granted} "
        f"AND objid = ({LOCK_KEY}) AND database = "
        "(SELECT oid FROM pg_database WHERE datname = current_database())",
    )


def wait_until(check: Callable[[], bool], timeout: float = 30) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.1)
    return False


def test_two_migrators_serialise_on_advisory_lock(db_url: str, tmp_path: Path) -> None:
    write_migrations(
        tmp_path,
        "mig_slow",
        {
            "slow": f"""
                op.execute("CREATE TABLE {MODULE}.runs (n int)")
                op.execute("INSERT INTO {MODULE}.runs VALUES (1)")
                op.execute("SELECT pg_sleep(4)")
            """
        },
    )
    first = run_migrate(db_url, tmp_path, "mig_slow")
    # synchronise on the first runner's own lock: this module's key, granted, in this database
    assert wait_until(lambda: bool(lock_rows(db_url, granted=True))), "first never took the lock"
    second = run_migrate(db_url, tmp_path, "mig_slow")
    assert wait_until(lambda: bool(lock_rows(db_url, granted=False))), "second never waited"
    out1, _ = first.communicate(timeout=60)
    out2, _ = second.communicate(timeout=60)
    assert first.returncode == 0, out1
    assert second.returncode == 0, out2
    assert query(db_url, f"SELECT count(*) FROM {MODULE}.runs") == [(1,)]
    assert query(db_url, f"SELECT version_num FROM {MODULE}.alembic_version") == [("0001",)]


def test_losing_the_lock_session_stops_the_migration_and_no_one_overlaps(
    db_url: str, tmp_path: Path
) -> None:
    write_migrations(
        tmp_path, "mig_long", {"long": 'op.execute("SELECT pg_sleep(25) /* long-migration */")'}
    )
    write_migrations(tmp_path, "mig_quick", {"quick": 'op.execute("SELECT 1")'})
    first = run_migrate(db_url, tmp_path, "mig_long")
    assert wait_until(lambda: bool(lock_rows(db_url, granted=True)))
    assert wait_until(
        lambda: bool(
            query(
                db_url,
                "SELECT 1 FROM pg_stat_activity WHERE query LIKE '%long-migration%' "
                "AND pid <> pg_backend_pid() AND state = 'active'",
            )
        )
    ), "the long migration never started"
    second = run_migrate(db_url, tmp_path, "mig_quick")
    assert wait_until(lambda: bool(lock_rows(db_url, granted=False))), "second never waited"
    holder = lock_rows(db_url, granted=True)[0][0]
    started = time.monotonic()
    query(db_url, f"SELECT pg_terminate_backend({holder})")
    out1, _ = first.communicate(timeout=60)
    out2, _ = second.communicate(timeout=60)
    assert first.returncode != 0, out1
    assert time.monotonic() - started < 20, "the first run kept working after its session died"
    assert second.returncode == 0, out2
    # nothing from the first run is still executing now that the second has finished
    assert (
        query(
            db_url,
            "SELECT 1 FROM pg_stat_activity WHERE query LIKE '%long-migration%' "
            "AND pid <> pg_backend_pid() AND state = 'active'",
        )
        == []
    )


def test_migration_over_lock_timeout_fails_loudly(db_url: str, tmp_path: Path) -> None:
    with psycopg.connect(db_url, autocommit=True) as setup:
        setup.execute(f"CREATE SCHEMA {MODULE}")
        setup.execute(f"CREATE TABLE {MODULE}.busy (id int)")
    write_migrations(
        tmp_path,
        "mig_locked",
        {"touch": f'op.execute("ALTER TABLE {MODULE}.busy ADD COLUMN x int")'},
    )
    with psycopg.connect(db_url) as holder:
        holder.execute(f"LOCK TABLE {MODULE}.busy IN ACCESS EXCLUSIVE MODE")
        started = time.monotonic()
        p = run_migrate(db_url, tmp_path, "mig_locked")
        out, _ = p.communicate(timeout=60)
        elapsed = time.monotonic() - started
    assert p.returncode != 0
    assert "lock timeout" in out.lower()
    assert elapsed < 30
    assert (
        query(
            db_url,
            "SELECT 1 FROM information_schema.columns "
            f"WHERE table_schema = '{MODULE}' AND table_name = 'busy' AND column_name = 'x'",
        )
        == []
    )


def test_leftover_dryrun_database_dropped(db_url: str, tmp_path: Path, admin_url: str) -> None:
    name = "oaf_dryrun_leftover_test"
    with psycopg.connect(admin_url, autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{name}"')
        conn.execute(f'CREATE DATABASE "{name}"')
    try:
        write_migrations(tmp_path, "mig_noop", {"noop": 'op.execute("SELECT 1")'})
        p = run_migrate(db_url, tmp_path, "mig_noop")
        out, _ = p.communicate(timeout=60)
        assert p.returncode == 0, out
        assert query(admin_url, f"SELECT 1 FROM pg_database WHERE datname = '{name}'") == []
    finally:
        with psycopg.connect(admin_url, autocommit=True) as conn:
            conn.execute(f'DROP DATABASE IF EXISTS "{name}"')


def test_bootstrap_without_a_hook_exits_non_zero_with_a_clear_message(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(migrate, "_find_bootstrap_hook", lambda: None)
    assert migrate.main(["bootstrap"]) != 0
    err = capsys.readouterr().err
    assert "bootstrap" in err and "oaf-api" in err


def test_bootstrap_runs_the_installed_hook(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def hook(argv: list[str]) -> int:
        seen.append(argv)
        return 0

    monkeypatch.setattr(migrate, "_find_bootstrap_hook", lambda: hook)
    assert migrate.main(["bootstrap", "--x", "1"]) == 0
    assert seen == [["--x", "1"]]


def test_hook_lookup_uses_the_entry_point_group(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: dict[str, object] = {}

    def fake_entry_points(**kw: object) -> list[object]:
        asked.update(kw)
        return []

    monkeypatch.setattr(migrate, "entry_points", fake_entry_points)
    assert migrate._find_bootstrap_hook() is None
    assert asked == {"group": "oaf_kernel.migrate_hooks", "name": "bootstrap"}
    assert migrate._find_guard_hook() is None
    assert asked == {"group": "oaf_kernel.migrate_hooks", "name": "guard"}


def test_dryrun_database_that_is_the_target_is_not_dropped(tmp_path: Path, admin_url: str) -> None:
    name = "oaf_dryrun_target_test"
    other = "oaf_dryrun_other_test"
    target_url = make_url(admin_url).set(database=name).render_as_string(hide_password=False)
    with psycopg.connect(admin_url, autocommit=True) as conn:
        for n in (name, other):
            conn.execute(f'DROP DATABASE IF EXISTS "{n}"')
            conn.execute(f'CREATE DATABASE "{n}"')
    try:
        write_migrations(
            tmp_path, "mig_target", {"t": f'op.execute("CREATE TABLE {MODULE}.t (id int)")'}
        )
        p = run_migrate(target_url, tmp_path, "mig_target")
        out, _ = p.communicate(timeout=60)
        assert p.returncode == 0, out
        assert query(target_url, f"SELECT count(*) FROM {MODULE}.t") == [(0,)]
        assert query(admin_url, f"SELECT count(*) FROM pg_database WHERE datname = '{other}'") == [
            (0,)
        ]
    finally:
        with psycopg.connect(admin_url, autocommit=True) as conn:
            for n in (name, other):
                conn.execute(f'DROP DATABASE IF EXISTS "{n}"')


def test_no_guard_installed_refuses_the_run_and_migrates_nothing(
    db_url: str, tmp_path: Path
) -> None:
    write_migrations(
        tmp_path, "mig_noguard", {"one": f'op.execute("CREATE TABLE {MODULE}.t (id int)")'}
    )
    p = run_migrate(db_url, tmp_path, "mig_noguard", guard=True)
    out, _ = p.communicate(timeout=60)
    assert p.returncode != 0
    assert "guard" in out and "--no-guard" in out
    assert (
        query(db_url, f"SELECT 1 FROM information_schema.schemata WHERE schema_name = '{MODULE}'")
        == []
    )


def _run_in_process(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, db_url: str, package: str
) -> int:
    monkeypatch.syspath_prepend(str(tmp_path))
    return migrate.main(
        ["upgrade", "--module", MODULE, "--migrations", package, "--database-url", db_url]
    )


def test_guard_runs_after_the_upgrade_under_the_lock(
    db_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_migrations(
        tmp_path, "mig_guard_ok", {"one": f'op.execute("CREATE TABLE {MODULE}.t (id int)")'}
    )
    seen: dict[str, object] = {}

    def guard(conn: sa.Connection, module: str) -> None:
        seen["module"] = module
        seen["table"] = conn.execute(sa.text(f"SELECT count(*) FROM {module}.t")).scalar_one()
        seen["lock_held_by_this_session"] = conn.execute(
            sa.text(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                "AND pid = pg_backend_pid() AND granted"
            )
        ).scalar_one()

    monkeypatch.setattr(migrate, "_find_guard_hook", lambda: guard)
    assert _run_in_process(monkeypatch, tmp_path, db_url, "mig_guard_ok") == 0
    assert seen == {"module": MODULE, "table": 0, "lock_held_by_this_session": 1}


def test_guard_failure_exits_non_zero(
    db_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    write_migrations(tmp_path, "mig_guard_bad", {"one": 'op.execute("SELECT 1")'})

    def guard(conn: sa.Connection, module: str) -> None:
        raise RuntimeError("policy on m01_identity.t drifted")

    monkeypatch.setattr(migrate, "_find_guard_hook", lambda: guard)
    assert _run_in_process(monkeypatch, tmp_path, db_url, "mig_guard_bad") != 0
    assert "drifted" in capsys.readouterr().err


def test_each_revision_gets_its_own_lock_timeout(db_url: str, tmp_path: Path) -> None:
    with psycopg.connect(db_url, autocommit=True) as setup:
        setup.execute(f"CREATE SCHEMA {MODULE}")
        setup.execute(f"CREATE TABLE {MODULE}.busy (id int)")
    write_migrations(
        tmp_path,
        "mig_twice",
        {
            "disable": 'op.execute("SET lock_timeout = 0")',
            "touch": f'op.execute("ALTER TABLE {MODULE}.busy ADD COLUMN x int")',
        },
    )
    with psycopg.connect(db_url) as holder:
        holder.execute(f"LOCK TABLE {MODULE}.busy IN ACCESS EXCLUSIVE MODE")
        p = run_migrate(db_url, tmp_path, "mig_twice")
        try:
            out, _ = p.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            pytest.fail("revision 2 inherited the disabled lock_timeout and waited")
    assert p.returncode != 0
    assert "lock timeout" in out.lower()


def test_module_name_longer_than_an_identifier_is_refused_before_any_database_work(
    capsys: pytest.CaptureFixture[str],
) -> None:
    long_name = "m01_" + "a" * 60
    assert len(long_name) == 64
    code = migrate.main(
        [
            "upgrade",
            "--module",
            long_name,
            "--migrations",
            "does_not_matter",
            "--database-url",
            "postgresql://nobody@127.0.0.1:1/none",  # would fail differently if it were used
            "--no-guard",
        ]
    )
    err = capsys.readouterr().err
    assert code != 0 and "63" in err
    ok = "m01_" + "a" * 59
    assert len(ok) == 63
    migrate.main(
        [
            "upgrade",
            "--module",
            ok,
            "--migrations",
            "does_not_matter",
            "--database-url",
            "x",
            "--no-guard",
        ]
    )
    assert "63" not in capsys.readouterr().err


@contextmanager
def runner_role(admin_url: str, db_url: str) -> Iterator[tuple[str, str, str]]:
    """A non-superuser that owns ``db_url``'s database, plus a second role it is not a member of.

    Yields (runner url, runner name, other name); drops the roles afterwards.
    """
    tag = uuid.uuid4().hex[:8]
    runner, other = f"oaf_t_run_{tag}", f"oaf_t_own_{tag}"
    database = make_url(db_url).database
    with psycopg.connect(admin_url, autocommit=True) as conn:
        conn.execute(f"CREATE ROLE {runner} LOGIN PASSWORD 'pw'")
        conn.execute(f"CREATE ROLE {other} NOLOGIN")
        conn.execute(f'ALTER DATABASE "{database}" OWNER TO {runner}')
    try:
        url = make_url(db_url).set(username=runner, password="pw")
        yield url.render_as_string(hide_password=False), runner, other
    finally:
        with psycopg.connect(db_url, autocommit=True) as conn:
            conn.execute(f"DROP OWNED BY {runner}")  # the schema the migration created
        with psycopg.connect(admin_url, autocommit=True) as conn:
            conn.execute(f'ALTER DATABASE "{database}" OWNER TO CURRENT_USER')
            conn.execute(f"DROP ROLE IF EXISTS {runner}")
            conn.execute(f"DROP ROLE IF EXISTS {other}")


def test_dryrun_cleanup_leaves_databases_owned_by_other_roles_and_still_upgrades(
    db_url: str, tmp_path: Path, admin_url: str
) -> None:
    tag = uuid.uuid4().hex[:8]
    theirs, mine = f"oaf_dryrun_theirs_{tag}", f"oaf_dryrun_mine_{tag}"
    with runner_role(admin_url, db_url) as (runner_url, runner, other):
        with psycopg.connect(admin_url, autocommit=True) as conn:
            conn.execute(f'CREATE DATABASE "{theirs}" OWNER {other}')
            conn.execute(f'CREATE DATABASE "{mine}" OWNER {runner}')
        try:
            write_migrations(tmp_path, "mig_owned", {"one": 'op.execute("SELECT 1")'})
            p = run_migrate(runner_url, tmp_path, "mig_owned")
            out, _ = p.communicate(timeout=60)
            assert p.returncode == 0, out
            assert query(admin_url, f"SELECT 1 FROM pg_database WHERE datname = '{theirs}'") == [
                (1,)
            ]
            assert query(admin_url, f"SELECT 1 FROM pg_database WHERE datname = '{mine}'") == []
            assert theirs not in out  # skipped silently
        finally:
            with psycopg.connect(admin_url, autocommit=True) as conn:
                for n in (theirs, mine):
                    conn.execute(f'DROP DATABASE IF EXISTS "{n}" WITH (FORCE)')


def test_dryrun_database_that_cannot_be_dropped_is_skipped_with_a_note(
    db_url: str, tmp_path: Path, admin_url: str
) -> None:
    mine = f"oaf_dryrun_busy_{uuid.uuid4().hex[:8]}"
    with runner_role(admin_url, db_url) as (runner_url, runner, _other):
        with psycopg.connect(admin_url, autocommit=True) as conn:
            conn.execute(f'CREATE DATABASE "{mine}" OWNER {runner}')
        busy_url = make_url(admin_url).set(database=mine).render_as_string(hide_password=False)
        try:
            with psycopg.connect(busy_url):  # a superuser session the runner cannot terminate
                write_migrations(tmp_path, "mig_busy", {"one": 'op.execute("SELECT 1")'})
                p = run_migrate(runner_url, tmp_path, "mig_busy")
                out, _ = p.communicate(timeout=60)
                assert p.returncode == 0, out
                assert mine in out and "left dry-run database" in out
                assert query(admin_url, f"SELECT 1 FROM pg_database WHERE datname = '{mine}'") == [
                    (1,)
                ]
        finally:
            with psycopg.connect(admin_url, autocommit=True) as conn:
                conn.execute(f'DROP DATABASE IF EXISTS "{mine}" WITH (FORCE)')


def test_a_connection_that_does_not_hold_its_own_lock_is_refused(
    db_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    write_migrations(tmp_path, "mig_pooler", {"one": f'op.execute("CREATE TABLE {MODULE}.t ()")'})
    monkeypatch.setattr(migrate, "_LOCK_HELD_SQL", "SELECT 0")  # what a pooler would show
    monkeypatch.syspath_prepend(str(tmp_path))
    code = migrate.main(
        [
            "upgrade",
            "--module",
            MODULE,
            "--migrations",
            "mig_pooler",
            "--database-url",
            db_url,
            "--no-guard",
        ]
    )
    assert code != 0
    assert "not a direct session" in capsys.readouterr().err
    assert query(db_url, "SELECT 1 FROM pg_tables WHERE tablename = 't'") == []
