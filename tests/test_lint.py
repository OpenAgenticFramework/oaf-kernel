# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

from pathlib import Path

import pytest

from oaf_kernel.db.lint import (
    MODULE_ROLE_SUFFIXES,
    main,
    scan_sql,
    scan_text,
)


def write(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def lint(capsys: pytest.CaptureFixture[str], *paths: Path) -> tuple[int, list[str]]:
    code = main([str(p) for p in paths])
    return code, capsys.readouterr().out.splitlines()


def test_lint_flags_set_config_and_bare_begin_and_foreign_schema(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    py = write(
        tmp_path,
        "m01_identity/repo.py",
        "async def f(session, conn):\n"
        "    await session.execute(\"SELECT set_config('app.tenant_id', 'x', true)\")\n"
        "    async with session.begin():\n"
        "        pass\n"
        "    conn.begin()\n",
    )
    sql = write(
        tmp_path,
        "m01_identity/db/migrations/versions/0001.sql",
        "CREATE TABLE m01_identity.a (id int);\nSELECT * FROM m02_tenancy.tenants;\n",
    )
    code, lines = lint(capsys, py, sql)
    assert code == 1
    assert any(ln.startswith(f"{py}:2:") and "set_config" in ln for ln in lines)
    assert any(ln.startswith(f"{py}:3:") and "begin" in ln for ln in lines)
    assert any(ln.startswith(f"{py}:5:") and "begin" in ln for ln in lines)
    assert any(ln.startswith(f"{sql}:2:") and "m02_tenancy" in ln for ln in lines)
    assert not any(ln.startswith(f"{sql}:1:") for ln in lines)


def test_lint_passes_clean_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ok = write(
        tmp_path,
        "m01_identity/ok.py",
        '"""Reads its own m01_identity.users and the oaf definers."""\n'
        'Q = "SELECT u.id FROM m01_identity.users u JOIN oaf.current_tenant() t ON u.id = t.id"\n'
        'R = "SELECT pg_catalog.now() FROM m01_identity.a a, m01_identity.b b WHERE a.id = b.id"\n'
        'MSG = "loaded from settings.json"\n',
    )
    sql = write(
        tmp_path,
        "m01_identity/ok.sql",
        "-- m02_tenancy.tenants is not ours\n"
        "/* FROM public.t */\n"
        "CREATE FUNCTION oaf.f() RETURNS int LANGUAGE plpgsql SET search_path = pg_catalog AS $$\n"
        "BEGIN RETURN (SELECT count(*) FROM m01_identity.users u WHERE u.id IS DISTINCT FROM 1); "
        "END $$;\n"
        "SELECT EXTRACT(year FROM u.created) FROM m01_identity.users u;\n"
        'SELECT * FROM "m01_identity".users;\n'
        "SELECT * FROM M01_IDENTITY.users;\n",
    )
    code, lines = lint(capsys, ok, sql)
    assert (code, lines) == (0, [])


SET_CONFIG_SQL = {
    "uppercase": "SELECT SET_CONFIG('app.tenant_id', 'x', true);\n",
    "comment inside the call": "SELECT set_config(/* c */ 'app.tenant_id', 'x', true);\n",
    "split after the paren": "SELECT set_config(\n  'app.tenant_id', 'x', true);\n",
    "schema qualified": "SELECT pg_catalog.set_config('app.tenant_id', 'x', true);\n",
    "quoted function name": "SELECT \"set_config\"('app.tenant_id', 'x', true);\n",
    "quoted qualified function": "SELECT pg_catalog.\"set_config\"('app.tenant_id', 'x', true);\n",
    "escape string name": "SELECT set_config(E'\\x61pp.tenant_id', 'x', true);\n",
    "concatenated literals": "SELECT set_config('ap'\n'p.tenant_id', 'x', true);\n",
    "another setting": "SELECT set_config('search_path', 'x', true);\n",
    "name from a parameter": "SELECT set_config(:name, 'x', true);\n",
    "inside a function body": "CREATE FUNCTION oaf.f() RETURNS void AS $b$ BEGIN "
    "PERFORM set_config('app.tenant_id', 'x', true); END $b$ LANGUAGE plpgsql;\n",
    "mentioned in a comment": "-- never call set_config here\nSELECT 1;\n",
}
SET_APP_SQL = {
    "one quoted identifier with the dot": "SET LOCAL \"app.tenant_id\" = 'x';\n",
    "one quoted identifier, no local": "SET \"APP.credential_hash\" TO 'x';\n",
    "quoted qualified": 'SET LOCAL "app"."tenant_id" = \'x\';\n',
    "quoted first part": "SET \"app\".tenant_id = 'x';\n",
    "quoted upper": 'SET SESSION "APP"."credential_hash" = \'x\';\n',
    "SET statement": "SET LOCAL app.tenant_id = 'x';\n",
    "SET statement plain": "SET app.credential_hash TO 'x';\n",
}


@pytest.mark.parametrize("sql", SET_CONFIG_SQL.values(), ids=SET_CONFIG_SQL.keys())
def test_set_config_in_any_form_is_flagged_in_sql_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    f = write(tmp_path, "m03_vault/x.sql", sql)
    code, lines = lint(capsys, f)
    assert code == 1, sql
    assert any("set_config" in ln for ln in lines), lines


@pytest.mark.parametrize("sql", SET_CONFIG_SQL.values(), ids=SET_CONFIG_SQL.keys())
def test_set_config_in_any_form_is_flagged_in_python_strings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    f = write(tmp_path, "m03_vault/x.py", f"Q = {sql!r}\n")
    code, lines = lint(capsys, f)
    assert code == 1, sql
    assert any("set_config" in ln for ln in lines), lines


@pytest.mark.parametrize("sql", SET_APP_SQL.values(), ids=SET_APP_SQL.keys())
def test_set_app_statements_are_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    f = write(tmp_path, "m03_vault/x.sql", sql)
    code, lines = lint(capsys, f)
    assert code == 1 and any("SET app" in ln for ln in lines)


def test_set_config_in_python_code_is_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cases = {
        "core func single quotes": "q = sa.func.set_config('app.tenant_id', h, True)\n",
        "core func double quotes": 'q = sa.func.set_config("app.tenant_id", h, True)\n',
        "another setting": "q = sa.func.set_config('search_path', h, True)\n",
        "dynamic name": "q = set_config(name, h, True)\n",
        "reference only": "f = sa.func.set_config\n",
        "upper case function": 'q = sa.func.SET_CONFIG("app.tenant_id", h, True)\n',
        "upper case bare name": "q = SET_CONFIG(name, h, True)\n",
        "mixed case function": "q = sa.func.Set_Config('app.tenant_id', h, True)\n",
    }
    for name, source in cases.items():
        f = write(tmp_path, f"m03_vault/{name.replace(' ', '_')}.py", source)
        code, lines = lint(capsys, f)
        assert code == 1, name
        assert any("set_config" in ln for ln in lines), (name, lines)


def test_scope_py_is_the_one_place_set_config_is_allowed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(
        tmp_path,
        "oaf_kernel/db/scope.py",
        "Q = \"SELECT set_config('app.tenant_id', :t, true)\"\n",
    )
    assert lint(capsys, f) == (0, [])
    g = write(tmp_path, "oaf_kernel/db/other.py", "Q = \"SELECT set_config('app.x', '', true)\"\n")
    assert lint(capsys, g)[0] == 1


@pytest.mark.parametrize(
    "source",
    [
        "tx = (session.begin\n())\n",
        "tx = session.begin( )\n",
        "tx = session . begin()\n",
        "async with engine.begin() as c:\n    pass\n",
        "tx = session.BEGIN()\n",
        "n = conn.begin_nested()\n",
        "f = session.begin\nf()\n",
    ],
)
def test_begin_variants_are_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], source: str
) -> None:
    f = write(tmp_path, "m01_identity/b.py", source)
    code, lines = lint(capsys, f)
    assert code == 1, source
    assert any("begin" in ln for ln in lines)


def test_begin_in_a_string_or_comment_is_not_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(tmp_path, "m01_identity/b.py", '# session.begin()\nX = "call session.begin()"\n')
    assert lint(capsys, f) == (0, [])


FOREIGN_SQL = {
    "public": "SELECT * FROM public.t;\n",
    "public quoted": 'SELECT * FROM "public".t;\n',
    "quoted": 'SELECT * FROM "m02_tenancy".t;\n',
    "quoted upper": 'SELECT * FROM "M02_TENANCY".t;\n',
    "upper case": "SELECT * FROM M02_TENANCY.t;\n",
    "comment before the dot": "SELECT * FROM m02_tenancy/* c */.t;\n",
    "newline before the dot": "SELECT * FROM m02_tenancy\n.t;\n",
    "newline after the dot": "SELECT * FROM m02_tenancy.\nt;\n",
    "second table in the list": "SELECT 1 FROM m01_identity.a a, m02_tenancy.b b;\n",
    "join": "SELECT 1 FROM m01_identity.a a JOIN m02_tenancy.b b ON a.x = b.x;\n",
    "delete using": "DELETE FROM m01_identity.a USING m02_tenancy.b WHERE a.id = b.id;\n",
    "truncate list": "TRUNCATE m01_identity.a, m02_tenancy.b;\n",
    "copy": "COPY m02_tenancy.t TO STDOUT;\n",
    "leading comment, no from": "/* explanation */ SELECT m02_tenancy.f();\n",
    "foreign key": "CREATE TABLE m01_identity.a (x int REFERENCES m02_tenancy.b (id));\n",
    "function call": "SELECT m02_tenancy.f(1);\n",
    "type cast": "SELECT x::m02_tenancy.kind FROM m01_identity.a;\n",
    "grant on": "GRANT SELECT ON m02_tenancy.b TO app;\n",
    "create index on": "CREATE INDEX i ON m02_tenancy.b (x);\n",
    "column of another schema": "SELECT m02_tenancy.b.x FROM m01_identity.a;\n",
    "search_path": "SET search_path TO m02_tenancy;\nSELECT * FROM tenants;\n",
    "search_path list": 'SET search_path = "m02_tenancy", pg_catalog;\n',
    "search_path string": "SET search_path TO 'm02_tenancy';\n",
    "create schema": "CREATE SCHEMA m02_tenancy;\n",
    "alter schema": "ALTER SCHEMA M02_Tenancy RENAME TO x;\n",
    "grant usage": "GRANT USAGE ON SCHEMA m02_tenancy TO app;\n",
    "carriage return ends a comment": "SELECT 1; -- comment\rSELECT * FROM m02_tenancy.tenants;\n",
    "inside a function body": "CREATE FUNCTION oaf.f() RETURNS int AS $$ BEGIN RETURN "
    "(SELECT count(*) FROM m02_tenancy.b); END $$ LANGUAGE plpgsql;\n",
    "dynamic sql string": "DO $$ BEGIN EXECUTE 'SELECT * FROM m02_tenancy.b'; END $$;\n",
}


@pytest.mark.parametrize("sql", FOREIGN_SQL.values(), ids=FOREIGN_SQL.keys())
def test_foreign_schema_variants_are_flagged_in_sql_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    f = write(tmp_path, "m01_identity/x.sql", sql)
    code, lines = lint(capsys, f)
    assert code == 1, sql
    assert any("schema" in ln for ln in lines), lines


@pytest.mark.parametrize("sql", FOREIGN_SQL.values(), ids=FOREIGN_SQL.keys())
def test_foreign_schema_variants_are_flagged_in_python_strings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    f = write(tmp_path, "m01_identity/x.py", f"Q = {sql!r}\n")
    code, lines = lint(capsys, f)
    assert code == 1, sql
    assert any("schema" in ln for ln in lines), lines


def test_carriage_return_ends_a_sql_comment_and_counts_as_a_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = tmp_path / "m01_identity" / "cr.sql"
    f.parent.mkdir()
    f.write_bytes(b"SELECT 1; -- comment\rSELECT * FROM m02_tenancy.tenants;\r\nSELECT 2;\r")
    code, lines = lint(capsys, f)
    assert code == 1 and lines[0].startswith(f"{f}:2:")  # the CR is a line break
    h = tmp_path / "m01_identity" / "cr_block.sql"
    h.write_bytes(b"/* a\rb\rc */ SELECT * FROM m02_tenancy.t;\n")
    code, lines = lint(capsys, h)
    assert code == 1 and lines[0].startswith(f"{h}:3:")  # two lone CRs inside a block comment
    g = tmp_path / "m01_identity" / "crlf.sql"
    g.write_bytes(b"SELECT 1;\r\n-- c\r\nSELECT * FROM m02_tenancy.t;\r\n")
    code, lines = lint(capsys, g)
    assert code == 1 and lines[0].startswith(f"{g}:3:")


UNSUPPORTED_ESCAPES = {
    "identifier in a function name": "SELECT U&\"set\\005fconfig\"('app.tenant_id', 'x', true);\n",
    "identifier as a schema": 'SELECT * FROM U&"m02_tenanc\\0079".tenants;\n',
    "lower case": 'SELECT * FROM u&"a\\0062c";\n',
    "string": "SET search_path TO U&'m02_tenanc\\0079';\n",
    "E string hex": r"DO $$ BEGIN EXECUTE E'SELECT * FROM m02\x5ftenancy.t'; END $$;" + "\n",
    "E string octal": r"SELECT E'\137';" + "\n",
    "E string unicode": r"SELECT E'\u005f';" + "\n",
    "E string long unicode": r"SELECT E'\U0000005f';" + "\n",
    "E string newline escape": r"CREATE FUNCTION oaf.f() RETURNS int LANGUAGE sql"
    r" AS E'SELECT 1 -- comment\nFROM m02_tenancy.t';" + "\n",
    "E string escaped name": r"CREATE FUNCTION oaf.f() RETURNS text LANGUAGE sql"
    r" AS E'SELECT set_\config(''app.tenant_id'', ''x'', true)';" + "\n",
    "E string any backslash": r"SELECT E'a\tb';" + "\n",
    "E string escaped quote": r"SELECT E'it\'s';" + "\n",
    "with uescape": "SELECT * FROM U&\"m02!0074enancy\" UESCAPE '!';\n",
}


@pytest.mark.parametrize("sql", UNSUPPORTED_ESCAPES.values(), ids=UNSUPPORTED_ESCAPES.keys())
def test_unsupported_escapes_are_a_violation_anywhere(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    for name, source in (("x.sql", sql), ("x.py", f"Q = {sql!r}\n")):
        f = write(tmp_path, f"m01_identity/{name}", source)
        code, lines = lint(capsys, f)
        assert code == 1, (name, sql)
        assert any("unsupported escape" in ln for ln in lines), lines


def test_foreign_schema_in_a_python_string_that_is_not_sql_is_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(tmp_path, "m01_identity/x.py", 'NAME = "m02_tenancy.tenants"\n')
    assert lint(capsys, f)[0] == 1
    g = write(tmp_path, "m01_identity/y.py", 'NAME = "don\'t; m02_tenancy.tenants"\n')
    assert lint(capsys, g)[0] == 1  # an apostrophe does not hide the rest of the string
    u = write(tmp_path, "m01_identity/u.py", 'Q = "/* never closed SELECT m02_tenancy.t"\n')
    assert lint(capsys, u)[0] == 1  # an unclosed comment does not hide the rest either
    c = write(tmp_path, "m01_identity/c.py", 'Q = "SELECT 1 -- m02_tenancy.t"\n')
    assert lint(capsys, c)[0] == 1  # in a Python string a comment is not trusted
    h = write(tmp_path, "m01_identity/z.py", '"""Mentions m02_tenancy.tenants."""\n')
    assert lint(capsys, h)[0] == 1


def test_unparseable_python_is_a_violation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(tmp_path, "m01_identity/broken.py", "def (:\n")
    code, lines = lint(capsys, f)
    assert code == 1 and "cannot parse" in lines[0]


def test_lint_scans_directories_recursively(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(tmp_path, "m02_tenancy/a/b/c.sql", "SELECT 1 FROM m01_identity.t;\n")
    write(tmp_path, "m02_tenancy/a/b/readme.md", "m01_identity.t\n")
    code, lines = lint(capsys, tmp_path)
    assert code == 1 and len(lines) == 1 and "c.sql:1:" in lines[0]


def test_oaf_migrations_may_name_oaf_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    good = write(
        tmp_path, "db/migrations/oaf/0001.sql", "CREATE FUNCTION oaf.f() RETURNS int ...;\n"
    )
    code, _ = lint(capsys, good)
    assert code == 0
    bad = write(tmp_path, "db/migrations/oaf/0002.sql", "SELECT * FROM m03_vault.secrets;\n")
    code, lines = lint(capsys, bad)
    assert code == 1 and "m03_vault" in lines[0]


def test_python_imports_naming_a_module_are_not_sql(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(tmp_path, "m01_identity/a.py", "from m02_tenancy.models import T\n")
    assert lint(capsys, f) == (0, [])


def test_lint_without_paths_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as e:
        main([])
    assert e.value.code != 0


def test_plain_strings_with_doubled_quotes_are_not_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(tmp_path, "m01_identity/e.sql", "SELECT 'it''s', 'a',\n'b';\n")
    assert lint(capsys, f) == (0, [])


CONCATENATED = {
    "foreign schema split": "CREATE FUNCTION oaf.f() RETURNS int LANGUAGE sql AS\n"
    "'SELECT 1 FROM m02_'\n'tenancy.t';\n",
    "set_config split": "SELECT 'set_'\n'config(1)';\n",
    "carriage return": "SELECT 'set_'\r'config(1)';\n",
    "crlf": "SELECT 'set_'\r\n'config(1)';\n",
    "comment between": "SELECT 'set_' -- c\n'config(1)';\n",
    "three pieces": "SELECT 'a'\n'b'\n'c';\n",
}


@pytest.mark.parametrize("sql", CONCATENATED.values(), ids=CONCATENATED.keys())
def test_newline_separated_literals_are_a_violation_in_sql_and_python(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    for name, source in (("x.sql", sql), ("x.py", f"Q = {sql!r}\n")):
        f = write(tmp_path, f"m01_identity/{name}", source)
        code, lines = lint(capsys, f)
        assert code == 1, (name, sql)
        assert any("unsupported literal concatenation" in ln for ln in lines), lines
        assert any("put them on one line or use ||" in ln for ln in lines), lines


def test_two_literals_on_one_line_are_not_newline_concatenation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # not valid SQL, but the newline is what the rule is about: none here, so no violation
    for name, source in (("x.sql", "SELECT 'a' 'b';\n"), ("x.py", "Q = \"SELECT 'a' 'b'\"\n")):
        f = write(tmp_path, f"m01_identity/{name}", source)
        assert lint(capsys, f) == (0, []), name


def test_literals_on_one_line_or_separated_by_other_tokens_are_not_concatenation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(
        tmp_path,
        "m01_identity/ok.sql",
        "SELECT 'a', 'b';\nINSERT INTO m01_identity.t VALUES ('a'),\n('b');\n",
    )
    assert lint(capsys, f) == (0, [])


def test_set_config_in_a_decoded_string_body_is_flagged() -> None:
    # \c decodes to c: the raw text has no "set_config", the decoded body does.
    found = scan_sql("SELECT E'set_\\config(1)'", "m01_identity")
    assert any("set_config" in message for _, message in found)
    # Pins the string-body check specifically: the body is one identifier-like word, so the
    # name check cannot fire. Relies on the body pattern being an unanchored substring search.
    assert any("set_config" in m for _, m in scan_sql("SELECT 'my_set_config_x'", "m01_identity"))


def test_set_config_as_a_name_is_flagged_on_its_own() -> None:
    # a quoted, mixed-case function name: no string body involved
    assert any("set_config" in m for _, m in scan_sql('SELECT "Set_Config"(1)', "m01_identity"))


def test_one_input_gives_one_line_per_problem() -> None:
    found = scan_text("SELECT set_config(1)", "m01_identity", 1, plain=True, set_config_ok=False)
    assert [m for _, m in found].count("set_config is only for scope.py") == 1


def test_a_backslash_that_is_the_last_character_of_an_e_string_is_flagged() -> None:
    found = scan_sql("SELECT E'abc\\", "m01_identity")
    assert any("unsupported escape" in m for _, m in found)


def test_clean_sql_gives_no_violations() -> None:
    clean = scan_sql("SELECT 'x'", "m01_identity")
    assert clean == []


def test_bytes_constants_are_scanned(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = write(tmp_path, "m01_identity/b.py", 'conn.execute(b"SELECT * FROM m02_tenancy.t")\n')
    assert lint(capsys, f)[0] == 1
    g = write(tmp_path, "m01_identity/c.py", "conn.execute(b\"SELECT set_config('x','y',true)\")\n")
    assert lint(capsys, g)[0] == 1


def test_a_file_that_is_not_utf8_is_a_violation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in ("bad.sql", "bad.py"):
        f = tmp_path / "m01_identity" / name
        f.parent.mkdir(exist_ok=True)
        f.write_bytes(b"SELECT '\xff\xfe';\n")
        code, lines = lint(capsys, f)
        assert code == 1 and f"{f}:1: cannot decode this file as UTF-8" in lines[0]


def test_a_path_that_does_not_exist_is_an_error_not_a_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    good = write(tmp_path, "m01_identity/ok.sql", "SELECT 1;\n")
    assert main([str(tmp_path / "m01_identiy")]) == 2
    assert "no such file or directory" in capsys.readouterr().err
    assert main([str(good), str(tmp_path / "typo")]) == 2
    capsys.readouterr()


def test_a_directory_with_nothing_to_scan_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "empty").mkdir()
    write(tmp_path, "empty/notes.md", "x")
    assert main([str(tmp_path / "empty")]) == 2
    assert "no .py or .sql files" in capsys.readouterr().err


def test_the_kernel_passes_its_own_lint(capsys: pytest.CaptureFixture[str]) -> None:
    import oaf_kernel

    root = Path(oaf_kernel.__file__).parent
    code, lines = lint(capsys, root)
    assert (code, lines) == (0, [])


def test_scope_py_may_use_begin_and_others_may_not(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ok = write(
        tmp_path,
        "oaf_kernel/db/scope.py",
        "async def f(e):\n    async with e.begin():\n        pass\n",
    )
    assert lint(capsys, ok) == (0, [])
    bad = write(
        tmp_path,
        "oaf_kernel/db/engine.py",
        "async def f(e):\n    async with e.begin():\n        pass\n",
    )
    assert lint(capsys, bad)[0] == 1


# A module's own and other modules' event-plumbing ROLES are not schemas (issue #56; rulings R33,
# R38). Every emitting module's migration grants to `<schema>_outbox_reader` and
# `<schema>_event_jobs`, and A92 grants to another module's `*_event_jobs`.
MODULE_ROLE_SQL = {
    "own outbox reader": "GRANT SELECT ON m01_identity.outbox TO m01_identity_outbox_reader;\n",
    "own event jobs": "GRANT EXECUTE ON FUNCTION m01_identity.f() TO m01_identity_event_jobs;\n",
    "another module's event jobs (A92)": "GRANT EXECUTE ON FUNCTION m01_identity.f() "
    "TO m05_tools_event_jobs;\n",
    "another module's outbox reader": "GRANT USAGE ON SCHEMA m01_identity "
    "TO m02_tenancy_outbox_reader;\n",
    "quoted": 'GRANT SELECT ON m01_identity.outbox TO "m01_identity_outbox_reader";\n',
    "upper case": "GRANT SELECT ON m01_identity.outbox TO M01_IDENTITY_OUTBOX_READER;\n",
    "role list": "GRANT SELECT ON m01_identity.outbox TO m01_identity_outbox_reader, "
    "m02_tenancy_outbox_reader;\n",
    "revoke": "REVOKE ALL ON SCHEMA m01_identity FROM m05_tools_event_jobs;\n",
    "alter default privileges": "ALTER DEFAULT PRIVILEGES IN SCHEMA m01_identity "
    "GRANT SELECT ON TABLES TO m01_identity_outbox_reader;\n",
    "set role": "SET ROLE m01_identity_event_jobs;\n",
    "owner to": "ALTER FUNCTION m01_identity.read_outbox(bigint, int) "
    "OWNER TO m01_identity_outbox_reader;\n",
    "authorization": "CREATE SCHEMA m01_identity AUTHORIZATION m01_identity_event_jobs;\n",
    "inside a function body": "CREATE FUNCTION oaf.f() RETURNS void AS $$ BEGIN "
    "GRANT SELECT ON m01_identity.outbox TO m01_identity_outbox_reader; END $$ LANGUAGE plpgsql;\n",
}


@pytest.mark.parametrize("sql", MODULE_ROLE_SQL.values(), ids=MODULE_ROLE_SQL.keys())
def test_module_role_names_are_not_read_as_schemas_in_sql(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    f = write(tmp_path, "m01_identity/x.sql", sql)
    assert lint(capsys, f) == (0, []), sql


@pytest.mark.parametrize("sql", MODULE_ROLE_SQL.values(), ids=MODULE_ROLE_SQL.keys())
def test_module_role_names_are_not_read_as_schemas_in_python_strings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    f = write(tmp_path, "m01_identity/x.py", f"Q = {sql!r}\n")
    assert lint(capsys, f) == (0, []), sql


# Negative control, the other direction: the discriminator is the dot, not the suffix. A token that
# ends in a role suffix but is USED as a schema qualifier is still a foreign schema.
ROLE_SHAPED_SCHEMA_SQL = {
    "qualifier": "SELECT * FROM m05_tools_event_jobs.t;\n",
    "function call": "SELECT m05_tools_event_jobs.f(1);\n",
    "own module's role as a qualifier": "SELECT * FROM m01_identity_outbox_reader.t;\n",
    "grant on a table of it": "GRANT SELECT ON m05_tools_event_jobs.t TO app;\n",
    "newline before the dot": "SELECT * FROM m05_tools_event_jobs\n.t;\n",
    "comment before the dot": "SELECT * FROM m05_tools_event_jobs/* c */.t;\n",
}


@pytest.mark.parametrize("sql", ROLE_SHAPED_SCHEMA_SQL.values(), ids=ROLE_SHAPED_SCHEMA_SQL.keys())
def test_a_role_shaped_name_used_as_a_schema_qualifier_is_still_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    f = write(tmp_path, "m01_identity/x.sql", sql)
    code, lines = lint(capsys, f)
    assert code == 1, sql
    assert any("schema" in ln for ln in lines), lines


@pytest.mark.parametrize("sql", ROLE_SHAPED_SCHEMA_SQL.values(), ids=ROLE_SHAPED_SCHEMA_SQL.keys())
def test_a_role_shaped_name_used_as_a_schema_qualifier_is_still_flagged_in_python_strings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    f = write(tmp_path, "m01_identity/x.py", f"Q = {sql!r}\n")
    code, lines = lint(capsys, f)
    assert code == 1, sql
    assert any("schema" in ln for ln in lines), lines


def test_a_real_foreign_schema_is_still_flagged_beside_a_role_grant(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The pair the fix has to keep apart, in one file."""
    f = write(
        tmp_path,
        "m01_identity/x.sql",
        "GRANT SELECT ON m01_identity.outbox TO m01_identity_outbox_reader;\n"
        "SELECT * FROM m03_vault.secrets;\n",
    )
    code, lines = lint(capsys, f)
    assert code == 1
    assert [ln.split(": ", 1)[1] for ln in lines] == ["schema m03_vault is not allowed here"]
    assert not any("m01_identity_outbox_reader" in ln for ln in lines), lines


def test_a_bare_foreign_schema_with_no_dot_is_still_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The reason the bare-name check exists: these name a schema with no qualifier at all."""
    for sql in (
        "SET search_path TO m02_tenancy;\n",
        "CREATE SCHEMA m02_tenancy;\n",
        "GRANT USAGE ON SCHEMA m02_tenancy TO app;\n",
    ):
        f = write(tmp_path, "m01_identity/x.sql", sql)
        assert lint(capsys, f)[0] == 1, sql


def test_the_role_suffixes_drive_the_check_rather_than_a_hardcoded_copy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Adding a suffix to MODULE_ROLE_SUFFIXES is the only edit the lint needs.

    Every suffix in the constant is accepted, and a role-shaped name whose suffix is NOT in it is
    still flagged — so the constant cannot silently stop being the thing the lint reads.
    """
    assert MODULE_ROLE_SUFFIXES, "the constant must not be empty"
    for suffix in MODULE_ROLE_SUFFIXES:
        f = write(
            tmp_path,
            "m01_identity/x.sql",
            f"GRANT SELECT ON m01_identity.outbox TO m01_identity{suffix};\n",
        )
        assert lint(capsys, f) == (0, []), suffix
    unknown = "_made_up_role"
    assert unknown not in MODULE_ROLE_SUFFIXES
    f = write(
        tmp_path,
        "m01_identity/x.sql",
        f"GRANT SELECT ON m01_identity.outbox TO m02_tenancy{unknown};\n",
    )
    assert lint(capsys, f)[0] == 1, unknown


# Review round 1, high: "a schema reference is always `schema.object`" is false. Each of these names
# a schema with no dot anywhere, and the first reaches its tables with no qualifier at all. A
# role-shaped name must not be exempt here — only a role OPERAND position is exempt.
BARE_SCHEMA_OPERATIONS = {
    "search_path": "SET search_path TO m05_tools_event_jobs;\nSELECT * FROM secrets;\n",
    "search_path quoted": 'SET search_path TO "m05_tools_event_jobs";\n',
    "search_path assignment": "SET search_path = m05_tools_event_jobs, pg_catalog;\n",
    "create schema": "CREATE SCHEMA m05_tools_event_jobs;\n",
    "alter schema owner": "ALTER SCHEMA m05_tools_event_jobs OWNER TO app;\n",
    "grant usage on schema": "GRANT USAGE ON SCHEMA m05_tools_event_jobs TO app;\n",
    "alter default privileges in schema": "ALTER DEFAULT PRIVILEGES IN SCHEMA "
    "m05_tools_event_jobs GRANT SELECT ON TABLES TO app;\n",
    "drop schema": "DROP SCHEMA m05_tools_event_jobs CASCADE;\n",
    "inside a dollar-quoted execute": "DO $$ BEGIN "
    "EXECUTE 'DROP SCHEMA m05_tools_event_jobs CASCADE'; END $$;\n",
    "own module's role shape, bare": "CREATE SCHEMA m01_identity_event_jobs;\n",
}


@pytest.mark.parametrize("sql", BARE_SCHEMA_OPERATIONS.values(), ids=BARE_SCHEMA_OPERATIONS.keys())
def test_a_role_shaped_name_in_a_bare_schema_operation_is_still_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    f = write(tmp_path, "m01_identity/x.sql", sql)
    code, lines = lint(capsys, f)
    assert code == 1, sql
    assert any("schema" in ln for ln in lines), lines


@pytest.mark.parametrize("sql", BARE_SCHEMA_OPERATIONS.values(), ids=BARE_SCHEMA_OPERATIONS.keys())
def test_a_role_shaped_name_in_a_bare_schema_operation_is_flagged_in_python_strings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    f = write(tmp_path, "m01_identity/x.py", f"Q = {sql!r}\n")
    code, lines = lint(capsys, f)
    assert code == 1, sql
    assert any("schema" in ln for ln in lines), lines


# Review round 1, medium: each string constant is scanned on its own, so a qualifier can be split
# across two of them. The name must not earn the exemption merely by having no dot beside it.
def test_a_qualifier_split_across_two_string_constants_is_still_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(
        tmp_path,
        "m01_identity/x.py",
        'Q = "SELECT * FROM m05_tools_event_jobs" + "/* comment */.secrets"\n',
    )
    code, lines = lint(capsys, f)
    assert code == 1
    assert any("m05_tools_event_jobs" in ln for ln in lines), lines


def test_a_role_shaped_name_alone_in_a_select_is_still_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """FROM introduces a role only in REVOKE; in a SELECT it is a table or schema."""
    f = write(tmp_path, "m01_identity/x.sql", "SELECT * FROM m05_tools_event_jobs;\n")
    assert lint(capsys, f)[0] == 1


def test_a_name_passed_to_format_as_an_identifier_is_still_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(
        tmp_path,
        "m01_identity/x.sql",
        "DO $$ BEGIN EXECUTE format('SELECT * FROM %I.secrets', 'm05_tools_event_jobs'); END $$;\n",
    )
    assert lint(capsys, f)[0] == 1


def test_a_role_shaped_name_is_exempt_only_in_a_granting_statement(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review round 2: the statement's FIRST keyword decides, not a keyword anywhere in it.

    `SELECT owner FROM s` and `GRANT ... ON search_path TO r` each contain one of the words the
    rule looks for without being what it suggests.
    """
    flagged = {
        "owner as a column name": "SELECT owner FROM m05_tools_event_jobs;\n",
        "owner and search_path as column names": "SELECT search_path, owner "
        "FROM m05_tools_event_jobs;\n",
        "a grant earlier in the file": "GRANT SELECT ON m01_identity.t TO app;\n"
        "SELECT * FROM m05_tools_event_jobs;\n",
        "a grant earlier, then a search_path": "GRANT SELECT ON m01_identity.t TO app;\n"
        "SET search_path TO m05_tools_event_jobs;\n",
    }
    for name, sql in flagged.items():
        assert lint(capsys, write(tmp_path, "m01_identity/a.sql", sql))[0] == 1, name
    allowed = {
        "search_path as an object name": "GRANT SELECT ON search_path TO m05_tools_event_jobs;\n",
        "owner to": "ALTER FUNCTION m01_identity.f() OWNER TO m01_identity_outbox_reader;\n",
        "grant inside a plpgsql block": "DO $$ BEGIN GRANT SELECT ON m01_identity.o "
        "TO m01_identity_outbox_reader; END $$;\n",
    }
    for name, sql in allowed.items():
        assert lint(capsys, write(tmp_path, "m01_identity/a.sql", sql)) == (0, []), name


# Review round 2: the plain pattern used to guess about bare names and got these wrong, flagging a
# legitimate grant whenever a comment, an embedded semicolon or a quoted operand confused it. It
# now matches qualifiers only and leaves bare names to the tokenizer.
AWKWARD_ROLE_GRANTS = {
    "comment between TO and the name": "GRANT SELECT ON m01_identity.t "
    "TO /* comment */ m05_tools_event_jobs;\n",
    "semicolon inside a comment": "GRANT SELECT ON m01_identity.t /* ; */ "
    "TO m05_tools_event_jobs;\n",
    "semicolon inside a quoted identifier": 'GRANT SELECT ON "a;b" TO m05_tools_event_jobs;\n',
    "the word search_path inside a comment": "GRANT SELECT ON m01_identity.t "
    "/* search_path */ TO m05_tools_event_jobs;\n",
    "quoted operand containing a space": "GRANT SELECT ON m01_identity.t "
    'TO "app user", m05_tools_event_jobs;\n',
    "authorization operand": "CREATE SCHEMA m01_identity AUTHORIZATION m05_tools_event_jobs;\n",
}


@pytest.mark.parametrize("sql", AWKWARD_ROLE_GRANTS.values(), ids=AWKWARD_ROLE_GRANTS.keys())
def test_an_awkwardly_written_role_grant_is_still_allowed_in_sql(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    assert lint(capsys, write(tmp_path, "m01_identity/x.sql", sql)) == (0, []), sql


@pytest.mark.parametrize("sql", AWKWARD_ROLE_GRANTS.values(), ids=AWKWARD_ROLE_GRANTS.keys())
def test_an_awkwardly_written_role_grant_is_still_allowed_in_python_strings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    assert lint(capsys, write(tmp_path, "m01_identity/x.py", f"Q = {sql!r}\n")) == (0, []), sql


# Review round 3, P1: the tokenizer is not enough on its own. An unterminated quoted identifier
# swallows the rest of the text as ONE token and emits no violation, so a real module schema after
# it is invisible to the token path. The lexing-independent pattern is what catches that, which is
# why it matches bare names and not only qualifiers.
def test_a_schema_hidden_behind_an_unterminated_quoted_identifier_is_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(
        tmp_path,
        "m01_identity/x.py",
        "sql = 'SELECT 1 AS \"label' + '\"; SET search_path TO m02_tenancy'\n",
    )
    code, lines = lint(capsys, f)
    assert code == 1
    assert any("m02_tenancy" in ln for ln in lines), lines


def test_both_paths_see_a_bare_name_after_a_stray_quote(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The token path once read this as one quoted identifier (issue #60); both paths see it."""
    hidden = '"; SET search_path TO m02_tenancy'
    assert any("m02_tenancy" in m for _, m in scan_sql(hidden, "m01_identity")), "token path"
    assert any(
        "m02_tenancy" in m
        for _, m in scan_text(hidden, "m01_identity", 1, plain=True, set_config_ok=False)
    ), "plain path"
    f = write(tmp_path, "m01_identity/x.py", f"Q = {hidden!r}\n")
    assert lint(capsys, f)[0] == 1


# Review round 3, P2: every plpgsql block keyword is a legal unquoted table name in PostgreSQL, so
# one is only a statement boundary when a statement keyword follows it.
BLOCK_WORDS_AS_TABLE_NAMES = {
    word: f"GRANT SELECT ON TABLE {word} TO m05_tools_event_jobs;\n"
    for word in ("begin", "then", "else", "loop", "do")
}


@pytest.mark.parametrize(
    "sql", BLOCK_WORDS_AS_TABLE_NAMES.values(), ids=BLOCK_WORDS_AS_TABLE_NAMES.keys()
)
def test_a_block_keyword_used_as_a_table_name_does_not_break_a_grant(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], sql: str
) -> None:
    assert lint(capsys, write(tmp_path, "m01_identity/x.sql", sql)) == (0, []), sql


def test_a_block_keyword_still_starts_a_statement_when_a_statement_follows(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The boundary must still work where it is real, or a GRANT in a plpgsql body breaks."""
    ok = "DO $$ BEGIN GRANT SELECT ON m01_identity.o TO m01_identity_outbox_reader; END $$;\n"
    assert lint(capsys, write(tmp_path, "m01_identity/a.sql", ok)) == (0, [])
    bad = "DO $$ BEGIN SELECT * FROM m05_tools_event_jobs; END $$;\n"
    assert lint(capsys, write(tmp_path, "m01_identity/b.sql", bad))[0] == 1


# Issue #60: an unterminated quoted identifier was the one blind spot of the tokenizer that emitted
# nothing. A `"` left open in one Python constant hid every name after it from the token path, and
# the plain path exempts role-shaped names, so a role-shaped qualifier split across constants
# passed. The open quote is now skipped and the text after it read as SQL, as a string body is.
# It is not a violation of its own: every Python string goes through this, and prose and ordinary
# code leave a `"` open all the time (review round 1, P1).


def test_the_text_after_an_unterminated_quoted_identifier_is_checked() -> None:
    found = scan_sql('SELECT 1 AS "label; SELECT * FROM m05_tools_event_jobs.t', "m01_identity")
    assert found == [(1, "schema m05_tools_event_jobs is not allowed here")], found
    assert scan_sql('SELECT 1 AS "label"', "m01_identity") == []
    assert scan_sql('SELECT 1 AS "a""b"', "m01_identity") == [], "a doubled quote is not a close"
    found = scan_sql('SELECT 1 AS "a""; SELECT * FROM m05_tools.t', "m01_identity")
    assert found == [(1, "schema m05_tools is not allowed here")], found


def test_a_name_after_an_unterminated_quoted_identifier_reports_its_own_line() -> None:
    found = scan_sql('SELECT 1 AS "label\n\nSELECT * FROM m05_tools_event_jobs.t', "m01_identity")
    assert found == [(3, "schema m05_tools_event_jobs is not allowed here")], found


def test_a_name_after_an_unterminated_quoted_identifier_is_flagged_in_a_sql_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(
        tmp_path,
        "m01_identity/x.sql",
        'SELECT 1;\nSELECT 1 AS "label;\nSELECT * FROM m05_tools_event_jobs.t;\n',
    )
    assert lint(capsys, f) == (1, [f"{f}:3: schema m05_tools_event_jobs is not allowed here"])


def test_a_role_shaped_qualifier_split_after_an_open_quote_is_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The exact case from the issue: unflagged before the fix."""
    f = write(
        tmp_path,
        "m01_identity/x.py",
        "sql = 'SELECT 1 AS \"label' + '\"; SELECT * FROM m05_tools_event_jobs' + '.t'\n",
    )
    code, lines = lint(capsys, f)
    assert code == 1
    assert any("m05_tools_event_jobs" in ln for ln in lines), lines


# Ordinary Python that leaves a `"` unpaired. Each failed `oaf-lint` while an unterminated quoted
# identifier was a violation of its own (review round 1, P1).
ORDINARY_STRAY_QUOTES = {
    "strip": "q = s.strip('\"')\n",
    "concatenation": "q = '\"' + name + '\"'\n",
    "inches": '"""The 12" display."""\n',
    "apostrophe_then_quotes": '"""It\'s the "best" option."""\n',
    "f_string_open": "x = f'\"{a}'\n",
    "f_string_close": "x = f'{a}\"'\n",
}


@pytest.mark.parametrize("source", ORDINARY_STRAY_QUOTES.values(), ids=ORDINARY_STRAY_QUOTES.keys())
def test_ordinary_python_with_a_stray_quote_is_not_a_violation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], source: str
) -> None:
    assert lint(capsys, write(tmp_path, "m01_identity/x.py", source)) == (0, []), source


# The five lines of oaf-api `e73e4d4` that failed the same way: docstrings where an apostrophe comes
# before a pair of double quotes, so the quotes pair across it and one is left open.
OAF_API_DOCSTRINGS = {
    "m02_service_746_748": (
        "async def f():\n"
        '    """Refuse a state-changing call made from a tenant that is not active.\n'
        "\n"
        "    The contract's blanket rule: *\"Every state-changing call in a suspended tenant is "
        "refused\n"
        "    with tenant.suspended, except reads, the owner's export, and the restore and "
        "reactivation\n"
        '    paths."* A57 enforces it for ``create_buyer_tenant`` inside the definer, under the '
        "row\n"
        "    lock. **A60 does not enforce it at all** -- it checks the credential kind, the "
        "target, the\n"
        "    parentage and the target's state, and never the caller's own.\n"
        '    """\n'
    ),
    "m02_service_1061": (
        "async def f():\n"
        '    """**Not built.** ``m02_tenancy.exports`` grants the API\n'
        "    login ``SELECT`` only -- section 1's \"the API reads these behind the wall, and "
        "writes none\n"
        '    of them" -- so a row is created by a definer.\n'
        "\n"
        "    503 rather than a queued ``TenantExport`` with no row behind it: the contract's "
        "``state``\n"
        '    is a promise that something is preparing the export, and an owner told "queued" '
        "would wait\n"
        "    for a download link that nothing is going to produce.\n"
        '    """\n'
    ),
    "m18_migration_0002_3_4": (
        '"""A43 refuses a lifecycle row naming the caller\'s own tenant (oaf-api#125).\n'
        "\n"
        'Contract M02 *The deletion transaction*, second form: "each ``\u2026_for`` definer '
        "also refuses a target\n"
        "equal to the caller's derived tenant\". M1's ``oaf.revoke_tenant_credentials_for`` "
        "and M3's\n"
        "``oaf.destroy_tenant_keys_for`` do.\n"
        '"""\n'
    ),
}


@pytest.mark.parametrize("source", OAF_API_DOCSTRINGS.values(), ids=OAF_API_DOCSTRINGS.keys())
def test_oaf_api_docstrings_with_unpaired_quotes_are_not_a_violation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], source: str
) -> None:
    # each in its own module's path, as in oaf-api: one of them names its own schema
    rel = "m18_files/migrations/0002.py" if "A43" in source else "m02_tenancy/service.py"
    assert lint(capsys, write(tmp_path, rel, source)) == (0, []), source


def test_an_f_string_embedding_a_quoted_identifier_is_not_a_violation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`ast` hands an f-string's literal parts over already split at each placeholder, so each part
    on its own holds half a quoted identifier. The f-string is read whole instead."""
    source = (
        "def f(conn, module, a, b):\n"
        "    conn.execute(f'CREATE SCHEMA IF NOT EXISTS \"{module}\"')\n"
        '    conn.execute(f\'SELECT "{a}"."{b}" FROM "{a}".t\')\n'
        "    conn.execute(f'SELECT {a!r:>{b}} AS \"x\"')\n"
    )
    assert lint(capsys, write(tmp_path, "m01_identity/x.py", source)) == (0, [])


def test_the_same_attack_inside_an_f_string_is_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Reading the f-string whole is what stops the attack simply moving into one."""
    for n, source in enumerate(
        (
            # one f-string: the parts are `SELECT 1 AS "label` and `"; ... .t`
            "q = f'SELECT 1 AS \"label{x}\"; SELECT * FROM m05_tools_event_jobs.t'\n",
            # the quote left open in an f-string, the name in the next constant
            "q = f'SELECT 1 AS \"{x}' + '\"; SELECT * FROM m05_tools_event_jobs' + '.t'\n",
            # a placeholder between a role-shaped name and its dot
            "q = f'GRANT USAGE ON SCHEMA s TO m05_tools_event_jobs{x}.t'\n",
        )
    ):
        code, lines = lint(capsys, write(tmp_path, f"m01_identity/x{n}.py", source))
        assert code == 1, source
        assert lines, source


def test_an_f_string_naming_a_foreign_schema_is_still_flagged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for n, source in enumerate(
        (
            "q = f'SELECT * FROM m02_tenancy.{t}'\n",
            "q = f'SELECT * FROM {t} JOIN m02_tenancy.x ON true'\n",
            "q = f'SET search_path TO m02_tenancy, {s}'\n",
        )
    ):
        code, lines = lint(capsys, write(tmp_path, f"m01_identity/y{n}.py", source))
        assert code == 1 and any("m02_tenancy" in ln for ln in lines), (source, lines)


def test_an_f_string_building_the_modules_own_role_name_is_not_a_violation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A module may build its own role names from MODULE_ROLE_SUFFIXES inside an f-string."""
    source = (
        "from oaf_kernel.db.lint import MODULE_ROLE_SUFFIXES\n"
        "Q = [f'GRANT USAGE ON SCHEMA m01_identity TO m01_identity{s}' for s in "
        "MODULE_ROLE_SUFFIXES]\n"
        "R = f'GRANT SELECT ON m01_identity.outbox TO {schema}_outbox_reader'\n"
    )
    assert lint(capsys, write(tmp_path, "m01_identity/x.py", source)) == (0, [])
    foreign = "Q = f'SELECT * FROM m02_tenancy{s}.t'\n"
    assert lint(capsys, write(tmp_path, "m01_identity/y.py", foreign))[0] == 1


# Review round 1, P2: a placeholder inside a quoted identifier stands for text that may be empty, so
# the identifier is read as its literal text. Read as `x `, `"{a}m05_tools_event_jobs".t` became
# the harmless `"x m05_tools_event_jobs".t` and passed, where main had flagged it.
PLACEHOLDER_IN_A_QUOTED_IDENTIFIER = {
    "select": "q = f'SELECT * FROM \"{a}m05_tools_event_jobs\".t'\n",
    "grant": "q = f'GRANT SELECT ON t TO \"{a}m05_tools_event_jobs\".t'\n",
    "implicit_concatenation": "q = 'SELECT * FROM \"' f'{a}' 'm05_tools_event_jobs\".t'\n",
    "inside_a_string_body": ('q = f"EXECUTE \'SELECT * FROM \\"{a}m05_tools_event_jobs\\".t\'"\n'),
    "inside_a_dollar_body": (
        "q = f'DO $$ BEGIN PERFORM 1 FROM \"{a}m05_tools_event_jobs\".t; END $$'\n"
    ),
    "after_the_name": "q = f'SELECT * FROM \"m05_tools_event_jobs{a}\".t'\n",
}


@pytest.mark.parametrize(
    "source",
    PLACEHOLDER_IN_A_QUOTED_IDENTIFIER.values(),
    ids=PLACEHOLDER_IN_A_QUOTED_IDENTIFIER.keys(),
)
def test_a_placeholder_inside_a_quoted_identifier_does_not_hide_a_foreign_qualifier(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], source: str
) -> None:
    f = write(tmp_path, "m01_identity/x.py", source)
    assert lint(capsys, f) == (1, [f"{f}:1: schema m05_tools_event_jobs is not allowed here"])


def test_a_role_named_through_a_placeholder_in_a_quoted_identifier_is_still_a_role(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = "q = f'GRANT SELECT ON m01_identity.t TO \"{a}m05_tools_event_jobs\"'\n"
    assert lint(capsys, write(tmp_path, "m01_identity/x.py", source)) == (0, [])


# Review round 1, P3: the placeholder's trailing space is what keeps it from fusing with a name
# after it. Fused, `{p}m05_tools_event_jobs.t` becomes `xm05_tools_event_jobs.t`, which is no module
# name, and the plain path declines role-shaped names, so nothing would flag it. Main flags all
# three; the last also pins that a placeholder is not read as nothing outside a quoted identifier.
def test_a_placeholder_directly_before_a_role_shaped_qualifier_does_not_hide_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for n, source in enumerate(
        (
            "q = f'SELECT * FROM {p}m05_tools_event_jobs.t'\n",
            "q = f'GRANT SELECT ON {p}m05_tools_outbox_reader.t TO r'\n",
            # read as nothing, the placeholder would leave a bare role in a role position
            "q = f'GRANT USAGE ON SCHEMA m01_identity TO {p}m05_tools_event_jobs'\n",
        )
    ):
        f = write(tmp_path, f"m01_identity/p{n}.py", source)
        code, lines = lint(capsys, f)
        assert code == 1 and any(ln.startswith(f"{f}:1: schema m05_tools_") for ln in lines), (
            source,
            lines,
        )
