# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-lint``: the data-access rules of ADR 0010 over ``.py`` and ``.sql`` files.

Deliberately blunt, and closed when unsure.

* ``set_config`` may not appear at all, outside ``oaf_kernel/db/scope.py``: as a call, an attribute,
  or the text ``set_config`` anywhere in a ``.sql`` file or a Python string (any case, quoted or
  not, any arguments, comments included). ``SET [LOCAL|SESSION] app.*`` is flagged too.
* ``.begin`` / ``.begin_nested`` may not be used on anything (Python ``ast``).
* Any name ``m<NN>_<name>`` other than the file's own module schema is a violation wherever it
  appears (qualifier, ``SET search_path``, ``CREATE SCHEMA``, ...), and so is the qualifier
  ``public.``; ``oaf`` and ``pg_catalog`` are fine. **One exception: the module event-plumbing
  roles.** A name ending in one of :data:`MODULE_ROLE_SUFFIXES` and **not** followed by ``.`` is a
  role, not a schema — every emitting module's migration grants to its own
  ``<schema>_outbox_reader`` and ``<schema>_event_jobs``, and may grant to another module's
  ``*_event_jobs`` (rulings R33, R38). Followed by ``.`` it is a qualifier again, so
  ``m05_tools_event_jobs.t`` is still a violation: a schema reference is always
  ``schema.object`` and a role name never is, which is the whole discriminator.
  SQL files are read through a tokenizer that
  strips comments, folds case, unquotes quoted identifiers and reads dollar-quoted bodies and string
  literals as SQL again; every Python string constant (docstrings included, whether or not it looks
  like SQL) is checked that way and also by a plain-text pattern that does not depend on lexing.
  Other qualifiers (``u.id``) are not schemas and are not checked. ``U&`` escaped identifiers and
  strings are not decoded: they are a violation anywhere. An unterminated quoted identifier is
  not one: its open quote is skipped and the text after it is read as SQL, the way a string body
  is, so nothing after a stray ``"`` goes unchecked and prose (``The 12" display.``) still passes.
  An f-string is read whole, because ``ast`` splits its literal text at every placeholder; each
  placeholder is a :data:`_PLACEHOLDER_MARK`, which reads as :data:`_FSTRING_PLACEHOLDER` in SQL
  text and as nothing inside a quoted identifier. Lines end at CR or LF.

The module is inferred from a ``m<NN>_<name>/`` path segment; ``migrations/oaf/`` is module ``oaf``;
a file with no module gets no schema check. A file that cannot be parsed is a violation.
"""

import argparse
import ast
import re
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

_MODULE_SEGMENT = re.compile(r"m\d{2}_[a-z0-9_]+")
_MODULE_SCHEMA = re.compile(r"m\d{2}_[a-z0-9_]+")
MODULE_ROLE_SUFFIXES: tuple[str, ...] = ("_outbox_reader", "_event_jobs")
"""Suffixes that make ``m<NN>_<name><suffix>`` a ROLE rather than a schema (rulings R33, R38).

One per role every emitting module owns. Dependents that build these role names should read this
tuple rather than keep their own copy; ``_MODULE_ROLE`` below is derived from it, so adding a role
here is the only edit the lint needs.
"""
_SKIP_DIRS = {".git", ".venv", "__pycache__", "node_modules", ".mypy_cache", ".ruff_cache"}
_IDENT_START = re.compile(r"[A-Za-z_\x80-\U0010ffff]")
_IDENT_BODY = re.compile(r"[\w$\x80-\U0010ffff]*")
_DOLLAR = re.compile(r"\$(?:[A-Za-z_\x80-\U0010ffff][\w\x80-\U0010ffff]*)?\$")
# Bare names as well as qualifiers, as a second path that does not depend on lexing. An
# unterminated quoted identifier used to swallow the rest of the text as one token (issue #56 review
# round 3); the tokenizer now reads that text as SQL (issue #60), and this pattern stays as the
# second path.
_PLAIN_NAME = re.compile(
    r'(?<![\w$])"?(m\d{2}_[a-z0-9_]+)"?(?![\w$])|(?<![\w$])"?(public)"?\s*\.', re.IGNORECASE
)
_UNICODE_ESCAPE = re.compile(r"(?<![\w$])u&\s*[\"']", re.IGNORECASE)
_MODULE_ROLE = re.compile(
    r"m\d{2}_[a-z0-9_]+?(?:" + "|".join(re.escape(s) for s in MODULE_ROLE_SUFFIXES) + r")"
)
# Where SQL expects a role rather than a schema. `ROLE` and `AUTHORIZATION` introduce one on their
# own, and so does the fixed pair `OWNER TO`. A plain `TO` or `FROM` introduces one only in a GRANT
# or REVOKE, which is decided by the statement's FIRST keyword — not by the keyword appearing
# somewhere in it, because `SELECT owner FROM s` and `GRANT ... ON search_path TO r` both contain
# one of these words without being what it suggests (issue #56 review round 2).
_ROLE_ONLY_INTRODUCERS = frozenset({"role", "authorization"})
_ROLE_INTRODUCERS = _ROLE_ONLY_INTRODUCERS | frozenset({"to", "from"})
_GRANTING_STATEMENTS = frozenset({"grant", "revoke"})
# A statement also starts after a plpgsql block keyword, so a GRANT inside a `$$ BEGIN ... END $$`
# body is still a GRANT. These words are all legal unquoted table names in PostgreSQL, so one
# counts as a boundary only when a statement keyword follows it (issue #56 review round 3:
# `GRANT SELECT ON TABLE begin TO <role>` was refused the exemption).
_STATEMENT_STARTERS = frozenset({"begin", "then", "else", "loop", "do"})
_STATEMENT_KEYWORDS = frozenset(
    {
        "alter",
        "call",
        "comment",
        "copy",
        "create",
        "declare",
        "delete",
        "do",
        "drop",
        "execute",
        "explain",
        "grant",
        "if",
        "insert",
        "perform",
        "prepare",
        "raise",
        "return",
        "revoke",
        "select",
        "set",
        "truncate",
        "update",
        "with",
    }
)
# Where an f-string placeholder stood. The tokenizer decides what it reads as, because that
# depends on where it lands, which only lexing can tell (issue #60 review round 1):
# * in SQL text, :data:`_FSTRING_PLACEHOLDER`. An identifier, so `m02_tenancy.{t}` is still a
#   qualifier, and fused onto a name before it (`m05_tools_event_jobs{x}.t`) it makes another name,
#   still foreign; followed by a space, so a placeholder before a name (`{p}m05_tools_event_jobs.t`)
#   cannot fuse with it and hide it.
# * inside a quoted identifier, nothing. The identifier is then its literal text, which is what it
#   is when the value is empty: `"{a}m05_tools_event_jobs".t` is read as the foreign qualifier it
#   can be, not as the harmless `"x m05_tools_event_jobs"`.
# * in a string or dollar body, itself: the body is read as SQL again, with the same rules.
# A NUL in a .sql file or a plain constant reads the same way; that is harmless.
_PLACEHOLDER_MARK = "\x00"
_FSTRING_PLACEHOLDER = "x "
_SET_CONFIG_TEXT = re.compile(r"set_config", re.IGNORECASE)
_KERNEL_SCOPE = ("oaf_kernel", "db", "scope.py")  # may use set_config and .begin()
_LINT_SOURCE = ("oaf_kernel", "db", "lint.py")


@dataclass
class Tok:
    kind: str  # ident, qident, string, dollar, punct
    value: str
    line: int


def module_of(path: Path) -> str | None:
    """The module schema a file belongs to, or ``None`` when its path does not say."""
    parts = path.parts
    for i, part in enumerate(parts[:-1]):
        if part == "migrations" and i + 1 < len(parts) - 1 and parts[i + 1] == "oaf":
            return "oaf"
    for part in parts[:-1]:
        if _MODULE_SEGMENT.fullmatch(part):
            return part
    return None


_LINE_BREAK = re.compile(r"\r\n|\r|\n")
_EOL = re.compile(r"[\r\n]")


def _newlines(text: str, start: int, end: int) -> int:
    """Line breaks in ``text[start:end]``: CR LF, a lone CR and a lone LF each count once."""
    return len(_LINE_BREAK.findall(text, start, end))


def tokenize_sql(text: str, base_line: int = 1) -> list[Tok]:
    """SQL tokens with comments removed. Unterminated strings and comments run to the end.

    An unterminated quoted identifier does not: its open quote is skipped and the text after it is
    read as SQL, as a string body is, so no name after a stray ``"`` is hidden (issue #60).
    A :data:`_PLACEHOLDER_MARK` reads as described where it is defined.
    """
    toks: list[Tok] = []
    string_end = 0
    i, n, line = 0, len(text), base_line
    while i < n:
        c = text[i]
        if c == "\n" or (c == "\r" and not text.startswith("\n", i + 1)):
            line += 1
            i += 1
        elif c == _PLACEHOLDER_MARK:
            text = text[:i] + _FSTRING_PLACEHOLDER + text[i + 1 :]
            n = len(text)
        elif c.isspace():
            i += 1
        elif text.startswith("--", i):
            m_eol = _EOL.search(text, i)
            i = n if m_eol is None else m_eol.start()
        elif text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            line += _newlines(text, i, j)
            i = j
        elif c == "'" or (c in "eE" and text.startswith("'", i + 1)):
            escapes = c != "'"
            start, j = line, i + (2 if escapes else 1)
            buf: list[str] = []
            undecoded = False
            while j < n:
                if escapes and text[j] == "\\":
                    # Any backslash in an E'' string is refused (flagged below); the body is still
                    # decoded best-effort so the rest of the scan sees roughly what the server sees.
                    undecoded = True
                    buf.append(text[j + 1 : j + 2])
                    j += 2
                elif text[j] == "'":
                    if text.startswith("''", j):
                        buf.append("'")
                        j += 2
                    else:
                        j += 1
                        break
                else:
                    buf.append(text[j])
                    j += 1
            value = "".join(buf)
            line += _newlines(text, i, j)
            previous = next((t for t in reversed(toks) if t.kind != "unsupported"), None)
            if (
                previous is not None
                and previous.kind == "string"
                and (_newlines(text, string_end, i) > 0)
            ):  # PostgreSQL joins literals separated by a newline; that is not modelled here
                toks.append(Tok("unsupported", "concat", start))
            toks.append(Tok("string", value, start))
            if undecoded:
                toks.append(Tok("unsupported", "E", start))
            string_end = j
            i = j
        elif c == '"':
            start, j = line, i + 1
            buf = []
            closed = False
            while j < n:
                if text.startswith('""', j):
                    buf.append('"')
                    j += 2
                elif text[j] == '"':
                    j += 1
                    closed = True
                    break
                elif text[j] == _PLACEHOLDER_MARK:
                    j += 1  # an f-string placeholder adds nothing to the literal name
                else:
                    buf.append(text[j])
                    j += 1
            if closed:
                line += _newlines(text, i, j)
                toks.append(Tok("qident", "".join(buf), start))
                i = j
            else:
                # Not a quoted identifier after all: a stray quote in prose or code. The text after
                # it is read as SQL, so nothing it would have swallowed goes unchecked.
                i += 1
        elif c == "$" and (m := _DOLLAR.match(text, i)):
            tag = m.group(0)
            end = text.find(tag, m.end())
            body_end = n if end < 0 else end
            toks.append(Tok("dollar", text[m.end() : body_end], line))
            nxt = n if end < 0 else end + len(tag)
            line += _newlines(text, i, nxt)
            i = nxt
        elif _IDENT_START.match(c):
            m2 = _IDENT_BODY.match(text, i + 1)
            assert m2 is not None
            while text.startswith(_PLACEHOLDER_MARK, m2.end()):  # a placeholder fused on the end
                text = text[: m2.end()] + _FSTRING_PLACEHOLDER + text[m2.end() + 1 :]
                n = len(text)
                m2 = _IDENT_BODY.match(text, i + 1)
                assert m2 is not None
            toks.append(Tok("ident", text[i : m2.end()].lower(), line))
            i = m2.end()
        elif text.startswith("::", i):
            toks.append(Tok("punct", "::", line))
            i += 2
        else:
            toks.append(Tok("punct", c, line))
            i += 1
    return toks


def _is_name(t: Tok | None) -> bool:
    return t is not None and t.kind in ("ident", "qident")


def _at(toks: list[Tok], i: int) -> Tok | None:
    return toks[i] if 0 <= i < len(toks) else None


def _line_of(text: str, pos: int, base_line: int) -> int:
    return base_line + _newlines(text, 0, pos)


def _role_operand_position(toks: list[Tok], i: int) -> bool:
    """True when ``toks[i]`` stands where SQL expects a role name.

    A bare name with no dot is NOT enough to call something a role: ``CREATE SCHEMA s``,
    ``DROP SCHEMA s`` and ``SET search_path TO s`` all name a schema without one, and the last
    reaches its tables with no qualifier at all. So the exemption is anchored on the statement.
    """
    j = i - 1
    while True:  # back over a comma-separated operand list
        tok = _at(toks, j)
        prev = _at(toks, j - 1)
        if tok is not None and tok.kind == "punct" and tok.value == "," and _is_name(prev):
            j -= 2
            continue
        break
    kw = _at(toks, j)
    if kw is None or kw.kind != "ident" or kw.value not in _ROLE_INTRODUCERS:
        return False
    if kw.value in _ROLE_ONLY_INTRODUCERS:
        return True
    before = _at(toks, j - 1)
    if (
        kw.value == "to"  # the fixed pair is OWNER TO; `owner FROM` is a column in a SELECT
        and before is not None
        and before.kind == "ident"
        and before.value == "owner"
    ):
        return True  # ALTER ... OWNER TO <role>
    return _statement_is_granting(toks, j)


def _statement_is_granting(toks: list[Tok], i: int) -> bool:
    """Whether ``toks[i]``'s statement starts GRANT, REVOKE or ALTER DEFAULT PRIVILEGES.

    The statement's FIRST keyword decides. A `GRANT` earlier in the file, or the word `owner` used
    as a column name, must not make a `SELECT` look like a grant.
    """
    start = 0
    for k in range(i, -1, -1):
        if toks[k].kind == "punct" and toks[k].value == ";":
            start = k + 1
            break
        if toks[k].kind == "ident" and toks[k].value in _STATEMENT_STARTERS:
            after = _at(toks, k + 1)
            if after is not None and after.kind == "ident" and after.value in _STATEMENT_KEYWORDS:
                start = k + 1
                break
    first = _at(toks, start)
    if first is None or first.kind != "ident":
        return False
    if first.value in _GRANTING_STATEMENTS:
        return True
    return first.value == "alter" and [t.value for t in toks[start + 1 : start + 3]] == [
        "default",
        "privileges",
    ]


def _is_module_role(name: str) -> bool:
    """A role, not a schema: ``m<NN>_<name><suffix>`` for a suffix in
    :data:`MODULE_ROLE_SUFFIXES`.
    """
    return _MODULE_ROLE.fullmatch(name.lower()) is not None


def _foreign_module(name: str, own: str | None) -> bool:
    folded = name.lower()
    return own is not None and _MODULE_SCHEMA.fullmatch(folded) is not None and folded != own


def _disallowed_qualifier(name: str, own: str | None) -> bool:
    return _foreign_module(name, own) or (own is not None and name.lower() == "public")


def scan_sql(
    text: str, own: str | None, base_line: int = 1, *, set_config_ok: bool = False
) -> list[tuple[int, str]]:
    """Violations in SQL text read through the tokenizer.

    Emits: a foreign schema name (or ``public.``), ``SET app.*``, ``set_config`` as a name or in a
    string body, an unsupported escape (backslash in an ``E''`` string) and an unsupported literal
    concatenation (a newline between two quoted literals).
    ``U&`` escapes are caught in scan_text.
    """
    toks = tokenize_sql(text, base_line)
    found: list[tuple[int, str]] = []
    for i, t in enumerate(toks):
        if t.kind == "unsupported":
            if t.value == "concat":
                found.append(
                    (
                        t.line,
                        "unsupported literal concatenation (newline between two quoted literals; "
                        "put them on one line or use ||)",
                    )
                )
            else:
                found.append((t.line, "unsupported escape (backslash in an E'' string)"))
            continue
        if t.kind in ("dollar", "string"):
            if not set_config_ok and _SET_CONFIG_TEXT.search(t.value):
                found.append((t.line, "set_config is only for scope.py"))
            found.extend(scan_sql(t.value, own, t.line, set_config_ok=set_config_ok))
            continue
        nxt = _at(toks, i + 1)
        if _is_name(t):
            if not set_config_ok and t.value.lower() == "set_config":
                found.append((t.line, "set_config is only for scope.py"))
            # A schema reference is always `schema.object`; a role name never is. So a name that
            # ends in a role suffix and is NOT followed by a dot is one of the module event-job or
            # outbox-reader roles (R33, R38), not a schema. Followed by a dot it is a qualifier
            # again, and foreign.
            qualifier = nxt is not None and nxt.kind == "punct" and nxt.value == "."
            role = _is_module_role(t.value) and _role_operand_position(toks, i)
            if _foreign_module(t.value, own) and not role:
                found.append((t.line, f"schema {t.value.lower()} is not allowed here"))
            elif qualifier and _disallowed_qualifier(t.value, own):
                found.append((t.line, f"schema {t.value.lower()} is not allowed here"))
        if t.kind == "ident" and t.value == "set" and nxt is not None:
            k = i + 2 if nxt.kind == "ident" and nxt.value in ("local", "session") else i + 1
            target, after = _at(toks, k), _at(toks, k + 1)
            if (
                target is not None
                and _is_name(target)
                and (
                    (
                        target.value.lower() == "app"
                        and after is not None
                        and after.kind == "punct"
                        and after.value == "."
                    )
                    or target.value.lower().startswith("app.")
                )
            ):
                found.append((t.line, "SET app.* is only for scoped_transaction"))
    return found


def scan_text(
    text: str, own: str | None, base_line: int, *, plain: bool, set_config_ok: bool
) -> list[tuple[int, str]]:
    """All checks for one piece of text. ``plain`` adds the lexing-independent qualifier pattern."""
    found = scan_sql(text, own, base_line, set_config_ok=set_config_ok)
    for m in [] if set_config_ok else _SET_CONFIG_TEXT.finditer(text):
        found.append((_line_of(text, m.start(), base_line), "set_config is only for scope.py"))
    for m in _UNICODE_ESCAPE.finditer(text):
        found.append((_line_of(text, m.start(), base_line), "unsupported escaped identifier (U&)"))
    if plain:
        for m in _PLAIN_NAME.finditer(text):
            name = m.group(1) or m.group(2)
            if not _disallowed_qualifier(name, own):
                continue
            if _is_module_role(name):
                # A role name is never a schema, whatever surrounds it. This path has no statement
                # context to judge *use* by, so it declines to judge: scan_sql, which has the token
                # stream, is what flags a role-shaped name used as a schema.
                continue
            line = _line_of(text, m.start(), base_line)
            found.append((line, f"schema {name.lower()} is not allowed here"))
    return list(dict.fromkeys(found))


def _fstring_text(node: ast.JoinedStr, own: str | None) -> str:
    """The f-string as one text, each placeholder a :data:`_PLACEHOLDER_MARK`.

    In SQL text, fused onto a foreign name the placeholder makes it a different foreign name, still
    flagged; so `m05_tools_event_jobs{x}.t` cannot pass as a role. Directly after the file's OWN
    schema it is kept apart instead: `m01_identity{suffix}` is how a module names its own roles,
    and no module schema starts with another one's name, so nothing foreign can be built that way.
    """
    out: list[str] = []
    for v in node.values:
        if isinstance(v, ast.Constant) and isinstance(v.value, str):
            out.append(v.value)
            continue
        before = "".join(out)
        own_end = own is not None and re.search(
            rf"(?<![\w$]){re.escape(own)}$", before, re.IGNORECASE
        )
        out.append(" " + _PLACEHOLDER_MARK if own_end else _PLACEHOLDER_MARK)
    return "".join(out)


def scan_python(
    text: str, own: str | None, *, set_config_ok: bool, begin_ok: bool = False
) -> list[tuple[int, str]]:
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return [(exc.lineno or 1, f"cannot parse this file ({exc.msg}); it was not checked")]
    found: list[tuple[int, str]] = []
    # An f-string's literal parts are cut at each placeholder, so one part can hold half a quoted
    # identifier. They are scanned as the whole f-string instead (issue #60), never one by one.
    fstring_parts = {
        id(v)
        for node in ast.walk(tree)
        if isinstance(node, ast.JoinedStr)
        for v in node.values
        if isinstance(v, ast.Constant)
    }
    for node in ast.walk(tree):
        if (
            not begin_ok
            and isinstance(node, ast.Attribute)
            and node.attr.lower() in ("begin", "begin_nested")
        ):
            found.append(
                (node.lineno, "open transactions through scoped_transaction, not .begin()")
            )
        elif not set_config_ok and (
            (isinstance(node, ast.Attribute) and node.attr.lower() == "set_config")
            or (isinstance(node, ast.Name) and node.id.lower() == "set_config")
        ):
            found.append((node.lineno, "set_config is only for scope.py"))
        elif isinstance(node, ast.JoinedStr):
            found.extend(
                scan_text(
                    _fstring_text(node, own),
                    own,
                    node.lineno,
                    plain=True,
                    set_config_ok=set_config_ok,
                )
            )
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str | bytes)
            and id(node) not in fstring_parts
        ):
            value = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
            found.extend(
                scan_text(value, own, node.lineno, plain=True, set_config_ok=set_config_ok)
            )
    return found


def scan(path: Path) -> list[tuple[int, str]]:
    if path.parts[-3:] == _LINT_SOURCE:
        return []  # the rules are written out in this file; it is the one file they cannot read
    try:
        with path.open(encoding="utf-8", newline="") as handle:  # keep CR: SQL ends lines on it
            text = handle.read()
    except UnicodeDecodeError:
        return [(1, "cannot decode this file as UTF-8; it was not checked")]
    own = module_of(path)
    in_scope_py = path.parts[-3:] == _KERNEL_SCOPE
    if path.suffix == ".sql":
        found = scan_text(text, own, 1, plain=False, set_config_ok=in_scope_py)
    else:
        found = scan_python(text, own, set_config_ok=in_scope_py, begin_ok=in_scope_py)
    return sorted(set(found))


def _files(paths: Sequence[Path]) -> Iterator[Path]:
    for root in paths:
        if root.is_dir():
            for f in sorted(root.rglob("*")):
                if f.suffix in (".py", ".sql") and f.is_file() and not _SKIP_DIRS & set(f.parts):
                    yield f
        elif root.is_file():
            yield root


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="oaf-lint", description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    args = parser.parse_args(argv)
    missing = [p for p in args.paths if not p.exists()]
    for p in missing:
        print(f"oaf-lint: {p}: no such file or directory", file=sys.stderr)
    if missing:
        return 2
    bad = scanned = 0
    for f in _files(args.paths):
        scanned += 1
        for n, message in scan(f):
            print(f"{f}:{n}: {message}")
            bad += 1
    if scanned == 0:
        print("oaf-lint: no .py or .sql files under the given paths", file=sys.stderr)
        return 2
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
