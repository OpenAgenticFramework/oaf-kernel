# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Time rules: aware UTC in memory, ISO-8601 with ``Z`` on the wire."""

from datetime import UTC, datetime


def utcnow() -> datetime:
    return datetime.now(UTC)


def isoformat_z(value: datetime) -> str:
    """Format an aware datetime as UTC ISO-8601 with a ``Z`` suffix (whole seconds if exact)."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("naive datetimes are not allowed; use timezone-aware UTC")
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
