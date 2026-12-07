# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M08 section 2, expression models (ADR 0003), as the contract writes them.

This is the one definition of each: ``oaf_kernel.contracts.m08_workflows`` re-exports them, so the
library, the contract's ``ExpressionLibrary`` Protocol, the fake and the suite all name the same
classes (an ``ExpressionError`` raised here is the one the contract's callers catch).
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

#: JSON numbers enter as float; integers outside +-2^53 as int (ADR 0003 point 4). A PEP 695
#: alias, so pydantic and the type checker read the same recursion.
type Value = None | bool | int | float | str | list[Value] | dict[str, Value]

ProblemCode = Literal[
    "expression.syntax",
    "expression.field_missing",
    "expression.limit_exceeded",
    "expression.type_mismatch",
    # Not yet in the M08 contract text: oaf-kernel#34's ruling adds it for a comprehension over a
    # map (RESULTS.md, "Error codes: golden set to the M08 contract").
    "expression.invalid",
]


class TextRange(BaseModel):
    model_config = _MODEL

    start: int = Field(ge=0)  # 0-based character offset into the whole text
    end: int = Field(ge=0)  # exclusive


class Expression(BaseModel):  # what parse returns; the parsed tree is private to the library
    model_config = _MODEL

    text: str
    form: Literal["cel", "holed"]  # "holed" when the text contains "{{"
    language_version: str


class ScopeShape(BaseModel):  # field names and JSON types, for check (no values)
    model_config = _MODEL

    item: dict[str, Any] | None = None  # a JSON-schema-like shape; None outside per-item scope
    items: bool = False  # True only for an all_items node
    node: dict[str, dict[str, Any]] = Field(default_factory=dict)  # earlier nodes' item shapes
    vars: dict[str, Any] = Field(default_factory=dict)


class RunScope(BaseModel):  # the `run` variable
    model_config = _MODEL

    id: str
    workflow_version: int | None
    started_at: AwareDatetime  # expression time; there is no now()
    trigger: dict[str, Any] | None = None


class Scope(BaseModel):
    model_config = _MODEL

    item: dict[str, Any] | None = None
    items: list[dict[str, Any]] | None = None  # only for an all_items node; never by reference
    node: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    run: RunScope
    vars: dict[str, Any] = Field(default_factory=dict)


# The implementation's comprehension budget is compiled in: 10,000 iterations per evaluation, not
# settable from Python (oaf-kernel#34 ruling 3). It is what enforces G3's 100,000 cost units, so a
# lower max_cost could not be honoured and is refused rather than silently ignored.
FIXED_ITERATION_BUDGET = 10_000
MIN_MAX_COST = 100_000


class Bounds(BaseModel):  # P4S-2 (README C93)
    model_config = _MODEL

    max_length: int = 4_096  # characters, checked before the parser
    max_depth: int = 32  # nesting, checked before the parser
    max_cost: int = 100_000  # cost units; never below MIN_MAX_COST (the fixed budget)
    max_wall_ms: int = 100  # wall clock per evaluation
    max_string_bytes: int = 1_048_576  # any string built
    max_list_elements: int = 10_000  # any list built

    @field_validator("max_cost")
    @classmethod
    def _cost_not_below_fixed_budget(cls, v: int) -> int:
        if v < MIN_MAX_COST:
            raise ValueError(
                f"max_cost {v} is below {MIN_MAX_COST}: the CEL implementation's budget is fixed "
                f"at {FIXED_ITERATION_BUDGET:,} iterations per evaluation and cannot be lowered"
            )
        return v


DEFAULT_BOUNDS = Bounds()


class Problem(BaseModel):
    model_config = _MODEL

    code: ProblemCode
    position: TextRange | None = None
    message_key: str  # the code
    params: dict[str, Any] = Field(default_factory=dict)  # e.g. {"field": "vip", "item_index": 0}


class ExpressionError(Exception):
    """An expression that produced no value. ``str()`` is a plain English sentence.

    Raised by ``parse``, ``evaluate`` and ``render``. A missing field is
    ``expression.field_missing`` with ``params = {"field", "item_index"}``; exceeding a bound is
    ``expression.limit_exceeded`` with ``params = {"bound": <Bounds field name>}``, and an
    ``items`` expression over a by-reference list is the same with ``bound =
    "items_by_reference"`` (P4S-17)."""

    problem: Problem

    def __init__(self, problem: Problem, message: str = "") -> None:
        super().__init__(message or problem.code)
        self.problem = problem

    @property
    def code(self) -> str:
        return self.problem.code


class WholeExpression(BaseModel):
    """A mapping value that is one CEL expression: it keeps its CEL type (ADR 0003 point 5)."""

    model_config = _MODEL

    expression: Expression


class HoledText(BaseModel):
    """A mapping value with ``{{ ... }}`` holes: it always evaluates to text."""

    model_config = _MODEL

    expression: Expression
    holes: list[TextRange]  # each hole's CEL text, as offsets into ``expression.text``
