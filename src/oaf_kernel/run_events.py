# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The run event envelope and its stream position (M09 section 2; rules Gap 6, phase 2 Gaps G1).

A ``RunEvent`` is an ``Event`` with the run it belongs to and its place in that run's stream:
``seq`` counts from 1 in commit order within an ``epoch``, and the epoch (from 1) changes when the
run's stream is rebuilt, so a client holding a position from another epoch is sent ``reset``.
``node_id`` and ``step_id`` stay in ``payload``; the envelope adds nothing else.

An SSE id and the ``after`` parameter are the position written ``"<epoch>.<seq>"``.
``parse_cursor`` accepts exactly two non-negative ASCII integers joined by one dot, each within a
Postgres ``bigint``; anything else is 400 ``run.event_cursor_invalid``, never a 500.
"""

import re
from typing import NamedTuple

from pydantic import Field

from oaf_kernel.errors import ApiError
from oaf_kernel.events import Event

__all__ = ["EventCursor", "RunEvent", "format_cursor", "parse_cursor"]

# The largest value a ``bigint`` column holds: a larger position can name no stored event.
_MAX_POSITION = 2**63 - 1
# ASCII digits only (``\d`` takes any Unicode digit); at most 19 before the range check.
_CURSOR = re.compile(r"([0-9]{1,19})\.([0-9]{1,19})")


class RunEvent(Event):
    run_id: str
    seq: int = Field(ge=1)
    epoch: int = Field(ge=1)


class EventCursor(NamedTuple):
    """A position in a run's event stream: after ``seq`` of ``epoch``. ``0.0`` is the start."""

    epoch: int
    seq: int


def format_cursor(cursor: EventCursor) -> str:
    return f"{cursor.epoch}.{cursor.seq}"


def parse_cursor(raw: str) -> EventCursor:
    match = _CURSOR.fullmatch(raw) if isinstance(raw, str) else None
    if match is None:
        raise ApiError("run.event_cursor_invalid", status=400)
    epoch, seq = int(match.group(1)), int(match.group(2))
    if epoch > _MAX_POSITION or seq > _MAX_POSITION:
        raise ApiError("run.event_cursor_invalid", status=400)
    return EventCursor(epoch, seq)
