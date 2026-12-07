# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Prefixed, time-sortable identifiers: ``<prefix>_<uuid7 hex>``."""

import re
import uuid

from uuid6 import uuid7

from oaf_kernel.errors import ApiError

_PREFIX = re.compile(r"[a-z]{2,5}")
_HEX32 = re.compile(r"[0-9a-f]{32}")


def new_id(prefix: str) -> str:
    """Return a new id such as ``run_018f...``; ids of one prefix sort by creation time."""
    if not _PREFIX.fullmatch(prefix):
        raise ValueError(f"id prefix must be 2-5 lowercase letters, got {prefix!r}")
    return f"{prefix}_{uuid7().hex}"


def to_uuid(value: str, prefix: str) -> uuid.UUID:
    """The UUID inside a prefixed id; ``request.bad_id`` on a wrong prefix or shape."""
    return uuid.UUID(hex=parse_id(value, prefix).partition("_")[2])


def from_uuid(value: uuid.UUID, prefix: str) -> str:
    """The prefixed id of a database UUID, for use at a boundary."""
    if not _PREFIX.fullmatch(prefix):
        raise ValueError(f"id prefix must be 2-5 lowercase letters, got {prefix!r}")
    return f"{prefix}_{value.hex}"


def parse_id(value: str, prefix: str) -> str:
    """Return ``value`` if it is a well-formed id with ``prefix``, else raise ``request.bad_id``."""
    if not _PREFIX.fullmatch(prefix):
        raise ApiError("request.bad_id", status=400, details={"expected_prefix": prefix})
    head, sep, tail = value.partition("_")
    if sep != "_" or head != prefix or not _HEX32.fullmatch(tail):
        raise ApiError("request.bad_id", status=400, details={"expected_prefix": prefix})
    return value
