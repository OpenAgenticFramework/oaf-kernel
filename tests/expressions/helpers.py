# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

from datetime import UTC, datetime
from typing import Any

from oaf_kernel.expressions import RunScope, Scope


def scope(
    item: dict[str, Any] | None = None,
    *,
    items: list[dict[str, Any]] | None = None,
    node: dict[str, list[dict[str, Any]]] | None = None,
    vars: dict[str, Any] | None = None,
) -> Scope:
    return Scope(
        item=item if item is not None or items is not None else {},
        items=items,
        node=node or {},
        run=RunScope(
            id="run_1",
            workflow_version=1,
            started_at=datetime(2026, 11, 18, 10, 0, tzinfo=UTC),
            trigger=None,
        ),
        vars=vars or {},
    )
