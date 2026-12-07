# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Cursor pagination: ``Page[T]`` responses and the ``limit`` / ``cursor`` query parameters."""

import base64
import binascii
import json
import math
from typing import Annotated, Any

from fastapi import Query
from pydantic import BaseModel

from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError

DEFAULT_LIMIT = 50
MAX_LIMIT = 200


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None = None


class PageParams:
    """Validated ``limit`` and ``cursor``; invalid input raises ``request.validation``."""

    __slots__ = ("cursor", "limit")

    def __init__(self, limit: int = DEFAULT_LIMIT, cursor: str | None = None) -> None:
        if not 1 <= limit <= MAX_LIMIT:
            raise ApiError(
                "request.validation",
                status=400,
                details={"field": "limit", "min": 1, "max": MAX_LIMIT},
            )
        self.limit = limit
        self.cursor = cursor


def page_params(
    limit: Annotated[int, Query(description=f"Page size, 1-{MAX_LIMIT}.")] = DEFAULT_LIMIT,
    cursor: Annotated[str | None, Query(description="Opaque cursor from `next_cursor`.")] = None,
) -> PageParams:
    """FastAPI dependency: ``params: PageParams = Depends(page_params)``."""
    return PageParams(limit=limit, cursor=cursor)


MAX_CURSOR_LENGTH = 4096


def _canonical_json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def encode_cursor(position: dict[str, Any], ctx: TenantContext) -> str:
    """An opaque cursor that names the caller's tenant as well as the position.

    Canonical unpadded base64url of compact JSON; raises ``ValueError`` if it would exceed
    ``MAX_CURSOR_LENGTH``.
    """
    raw = _canonical_json({"t": ctx.tenant_id, "p": position})
    cursor = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    if len(cursor) > MAX_CURSOR_LENGTH:
        raise ValueError(f"cursor longer than {MAX_CURSOR_LENGTH} characters")
    return cursor


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _no_constant(name: str) -> Any:
    raise ValueError(f"non-finite number {name}")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):  # ``1e400`` parses to infinity without reaching parse_constant
        raise ValueError(f"non-finite number {text}")
    return value


def decode_cursor(raw: str, ctx: TenantContext) -> dict[str, Any]:
    """The position in a cursor; ``request.bad_cursor`` unless it is exactly what
    ``encode_cursor`` produces (canonical base64url of canonical JSON with the keys ``t`` and
    ``p`` only), within the size cap, and names the caller's tenant.

    The tenant check catches a cursor carried across tenants by mistake; it is not a security
    boundary, because a client can write a cursor by hand (rules, Gap 7). Row-level security
    re-applies the caller's scope to whatever position the cursor names.
    """
    bad = ApiError("request.bad_cursor", status=400)
    if not raw or len(raw) > MAX_CURSOR_LENGTH:
        raise bad
    try:
        decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode() != raw:
            raise bad  # not the canonical encoding (stray bits, wrong padding length)
        data = json.loads(
            decoded,
            object_pairs_hook=_no_duplicate_keys,
            parse_float=_finite_float,
            parse_constant=_no_constant,
        )
        if not isinstance(data, dict) or set(data) != {"t", "p"}:
            raise bad
        position = data["p"]
        if (
            data["t"] != ctx.tenant_id
            or not isinstance(position, dict)
            or _canonical_json(data) != decoded
        ):
            raise bad
    except (binascii.Error, ValueError, RecursionError) as exc:
        raise bad from exc
    return position
