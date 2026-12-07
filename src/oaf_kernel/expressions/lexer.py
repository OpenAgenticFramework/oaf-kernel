# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A small CEL tokenizer: enough to measure nesting, find holes, receivers and field paths.

It never decides what an expression means; the implementation's parser does. It only has to agree
with that parser about where string literals start and end, so brackets and braces inside a string
are not counted, and about which tokens form a member chain (``a.b[0].c(x)``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUMBER = re.compile(
    r"0[xX][0-9a-fA-F]+[uU]?|(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][+-]?[0-9]+)?[uU]?"
)
_STRING_PREFIX = re.compile(r"(?:[rR][bB]?|[bB][rR]?)?(?='|\")")
_OPERATORS = ("==", "!=", "<=", ">=", "&&", "||")
OPENERS = {"(": ")", "[": "]", "{": "}"}
CLOSERS = {v: k for k, v in OPENERS.items()}


@dataclass(frozen=True)
class Token:
    kind: str  # "ident", "number", "string", "op"
    text: str
    start: int
    end: int


def skip_string(text: str, i: int) -> int:
    """Index just past the string literal starting at ``text[i]`` (a quote, maybe after r/b)."""
    j = i
    raw = False
    while j < len(text) and text[j] in "rRbB":
        raw = raw or text[j] in "rR"
        j += 1
    q = text[j]
    triple = text.startswith(q * 3, j)
    end = q * 3 if triple else q
    j += 3 if triple else 1
    while j < len(text):
        if not raw and text[j] == "\\":
            j += 2
            continue
        if text.startswith(end, j):
            return j + len(end)
        j += 1
    return len(text)


def is_string_start(text: str, i: int) -> bool:
    if text[i] in "'\"":
        return True
    if text[i] not in "rRbB":
        return False
    m = _STRING_PREFIX.match(text, i)
    if not m or m.end() == i:
        return False
    return i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")


def tokenize(text: str) -> list[Token]:
    out: list[Token] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if is_string_start(text, i):
            j = skip_string(text, i)
            out.append(Token("string", text[i:j], i, j))
            i = j
            continue
        if c.isdigit() or (c == "." and i + 1 < n and text[i + 1].isdigit() and _after_value(out)):
            m = _NUMBER.match(text, i)
            if m and m.end() > i:
                out.append(Token("number", m.group(), i, m.end()))
                i = m.end()
                continue
        m = _IDENT.match(text, i)
        if m:
            out.append(Token("ident", m.group(), i, m.end()))
            i = m.end()
            continue
        op = next((o for o in _OPERATORS if text.startswith(o, i)), c)
        out.append(Token("op", op, i, i + len(op)))
        i += len(op)
    return out


def _after_value(out: list[Token]) -> bool:
    """A '.' followed by a digit starts a number only where a value may begin."""
    if not out:
        return True
    last = out[-1]
    return last.kind == "op" and last.text not in (")", "]", "}")


def nesting_depth(text: str) -> int:
    depth = best = 0
    for tok in tokenize(text):
        if tok.kind != "op":
            continue
        if tok.text in OPENERS:
            depth += 1
            best = max(best, depth)
        elif tok.text in CLOSERS:
            depth = max(0, depth - 1)
    return best


def matching(tokens: list[Token]) -> dict[int, int]:
    """Index of each bracket token's partner, both ways; unbalanced brackets are left out."""
    pairs: dict[int, int] = {}
    stack: list[int] = []
    for i, tok in enumerate(tokens):
        if tok.kind != "op":
            continue
        if tok.text in OPENERS:
            stack.append(i)
        elif tok.text in CLOSERS and stack and tokens[stack[-1]].text == CLOSERS[tok.text]:
            j = stack.pop()
            pairs[i] = j
            pairs[j] = i
    return pairs


def _ends_value(tok: Token) -> bool:
    return tok.kind in ("ident", "number", "string") or tok.text in (")", "]", "}")


def receiver_start(tokens: list[Token], pairs: dict[int, int], dot: int) -> int | None:
    """The index of the first token of the member chain that ends just before ``tokens[dot]``.

    ``a.b[0].c(x).map(...)``: for the ``.`` before ``map`` this is the index of ``a``. None when
    nothing precedes the dot (a leading-dot name).
    """
    j = dot - 1
    if j < 0 or not _ends_value(tokens[j]):
        return None
    while True:
        tok = tokens[j]
        if tok.kind == "op" and tok.text in CLOSERS:
            m = pairs.get(j)
            if m is None:
                return j
            prev = tokens[m - 1] if m > 0 else None
            if tok.text == ")":
                if prev is not None and prev.kind == "ident":
                    j = m - 1
                    continue
                return m
            if tok.text == "]":
                if prev is not None and _ends_value(prev):
                    j = m - 1  # an index applied to what precedes
                    continue
                return m  # a list literal
            if prev is not None and prev.kind == "ident":
                j = m - 1  # Message{...}
                continue
            return m  # a map literal
        # an identifier, number or string literal
        if j >= 2 and tokens[j - 1].text == "." and _ends_value(tokens[j - 2]):
            j -= 2
            continue
        if (
            j >= 3
            and tokens[j - 1].text == "?"
            and tokens[j - 2].text == "."
            and _ends_value(tokens[j - 3])
        ):
            j -= 3
            continue
        if j >= 1 and tokens[j - 1].text == ".":
            return j - 1  # a leading-dot name
        return j
