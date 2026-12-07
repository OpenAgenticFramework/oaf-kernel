# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M08 expression library: CEL with ``{{ … }}`` holes (ADR 0003), the only evaluator.

M09 calls it in the orchestrator process for edge mappings, node settings and conditions; the API
previews and checks through it; nothing else evaluates an expression. The implementation is
``cel-expr-python`` (oaf-kernel#34), evaluated in killable worker processes (``worker.py``).

    lib = CelExpressionLibrary()
    expr = lib.parse("Order {{ item.id }}")
    lib.evaluate(expr, scope)            # "Order 42"
"""

from __future__ import annotations

from typing import Any

from oaf_kernel.expressions import engine
from oaf_kernel.expressions.bounds import check_built, check_text, limit_exceeded, problem
from oaf_kernel.expressions.check import _piece_problems, _selected, scope_shape_from_items
from oaf_kernel.expressions.lexer import tokenize
from oaf_kernel.expressions.models import (
    DEFAULT_BOUNDS,
    Bounds,
    Expression,
    ExpressionError,
    HoledText,
    Problem,
    RunScope,
    Scope,
    ScopeShape,
    TextRange,
    Value,
    WholeExpression,
)
from oaf_kernel.expressions.numbers import rfc3339, to_cel
from oaf_kernel.expressions.render import Part, is_holed, split
from oaf_kernel.expressions.version import LANGUAGE_VERSION
from oaf_kernel.expressions.worker import WorkerPool, default_pool, scope_payload

__all__ = [
    "DEFAULT_BOUNDS",
    "LANGUAGE_VERSION",
    "Bounds",
    "CelExpressionLibrary",
    "Expression",
    "ExpressionError",
    "HoledText",
    "Problem",
    "RunScope",
    "Scope",
    "ScopeShape",
    "TextRange",
    "Value",
    "WholeExpression",
    "parse_mapping_value",
    "scope_shape_from_items",
]


def _pieces(text: str, bounds: Bounds) -> list[Part]:
    """Bounds first, then the implementation's parser on each CEL piece."""
    if len(text) > bounds.max_length:
        check_text(text, bounds)
    if is_holed(text):
        parts = split(text)
        for p in parts:
            if p.kind == "hole":
                check_text(p.text, bounds)
    else:
        check_text(text, bounds)
        parts = [Part("cel", text, 0)]
    for p in parts:
        if p.kind != "text":
            engine.compiled(p.text, p.start)
    return parts


def _activation(scope: Scope) -> dict[str, Any]:
    data: dict[str, Any] = {
        "node": to_cel(scope.node),
        "run": {
            "id": scope.run.id,
            "workflow_version": to_cel(scope.run.workflow_version),
            "started_at": rfc3339(scope.run.started_at),
            "trigger": to_cel(scope.run.trigger),
        },
        "vars": to_cel(scope.vars),
    }
    if scope.item is not None:
        data["item"] = to_cel(scope.item)
    if scope.items is not None:
        data["items"] = to_cel(scope.items)
    return data


class CelExpressionLibrary:
    """M08 section 2 ``ExpressionLibrary``."""

    language_version: str = LANGUAGE_VERSION

    def __init__(self, pool: WorkerPool | None = None) -> None:
        self._pool = pool

    @property
    def pool(self) -> WorkerPool:
        return self._pool if self._pool is not None else default_pool()

    def parse(self, text: str, bounds: Bounds = DEFAULT_BOUNDS) -> Expression:
        """Length and nesting are checked before the parser; raises ExpressionError."""
        _pieces(text, bounds)
        return Expression(
            text=text,
            form="holed" if is_holed(text) else "cel",
            language_version=self.language_version,
        )

    def check(self, expr: Expression, scope_shape: ScopeShape) -> list[Problem]:
        """Unknown variables, fields missing from the shape, type mismatches; never evaluates."""
        try:
            parts = _pieces(expr.text, DEFAULT_BOUNDS)
        except ExpressionError as err:
            return [err.problem]
        problems: list[Problem] = []
        for p in parts:
            if p.kind == "text":
                continue
            problems += _unavailable(p, scope_shape)
            problems += _piece_problems(p.text, p.start, scope_shape)
        return problems

    def evaluate(
        self,
        expr: Expression,
        scope: Scope,
        bounds: Bounds = DEFAULT_BOUNDS,
        *,
        item_index: int = 0,
    ) -> Value:
        """A "holed" expression evaluates to its rendered text; raises ExpressionError.

        ``item_index`` names the item in a missing-field message (ADR 0003 point 6).
        """
        if expr.language_version != self.language_version:
            raise ValueError(
                f"expression language {expr.language_version!r} is not "
                f"{self.language_version!r}; this library cannot evaluate it"
            )
        parts = _pieces(expr.text, bounds)
        payload, digest = scope_payload(_activation(scope))
        wire = [(p.kind, p.text, p.start) for p in parts]
        return self.pool.run(wire, payload, digest, bounds, item_index)

    def render(
        self,
        text_with_holes: str,
        scope: Scope,
        bounds: Bounds = DEFAULT_BOUNDS,
        *,
        item_index: int = 0,
    ) -> str:
        """ADR 0003 point 5. A text without holes is returned as it is."""
        if not is_holed(text_with_holes):
            if len(text_with_holes) > bounds.max_length:
                raise limit_exceeded("max_length", bounds)
            check_built(text_with_holes, bounds)
            return text_with_holes
        value = self.evaluate(
            self.parse(text_with_holes, bounds), scope, bounds, item_index=item_index
        )
        assert isinstance(value, str)
        return value

    def parse_mapping_value(self, text: str) -> WholeExpression | HoledText:
        """A mapping value: one whole CEL expression, or a text with holes (ADR 0003 point 1)."""
        expr = self.parse(text)
        if expr.form == "cel":
            return WholeExpression(expression=expr)
        holes = [
            TextRange(start=p.start, end=p.start + len(p.text))
            for p in split(text)
            if p.kind == "hole"
        ]
        return HoledText(expression=expr, holes=holes)


def _unavailable(part: Part, shape: ScopeShape) -> list[Problem]:
    """``item`` outside a per-item scope and ``items`` outside an all-items node."""
    out: list[Problem] = []
    tokens = tokenize(part.text)
    for i, tok in enumerate(tokens):
        if tok.kind != "ident" or _selected(tokens, i):
            continue
        if (tok.text == "item" and shape.item is None) or (tok.text == "items" and not shape.items):
            out.append(
                problem(
                    "expression.syntax",
                    TextRange(start=part.start + tok.start, end=part.start + tok.end),
                    name=tok.text,
                )
            )
    return out


_default_library = CelExpressionLibrary()


def parse_mapping_value(text: str) -> WholeExpression | HoledText:
    return _default_library.parse_mapping_value(text)
