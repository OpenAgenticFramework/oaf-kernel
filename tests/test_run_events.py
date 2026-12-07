# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The run event envelope and its stream cursor (M09 section 2; phase 2 Gaps G1)."""

import pytest
from pydantic import ValidationError

from oaf_kernel.context import Actor
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.events import Event
from oaf_kernel.run_events import EventCursor, RunEvent, format_cursor, parse_cursor
from oaf_kernel.time import utcnow

SYSTEM = Actor(kind="system", id="sys")


def run_event(**overrides: object) -> RunEvent:
    fields: dict[str, object] = {
        "id": "evt_1",
        "tenant_id": "ten_1",
        "type": "run.step.started",
        "time": utcnow(),
        "actor": SYSTEM,
        "payload": {"step_id": "stp_1"},
        "run_id": "run_1",
        "seq": 7,
        "epoch": 1,
    }
    fields.update(overrides)
    return RunEvent.model_validate(fields)


def test_run_event_is_an_event_with_run_id_seq_and_epoch():
    e = run_event()
    assert isinstance(e, Event) and format_cursor(EventCursor(e.epoch, e.seq)) == "1.7"
    # node_id and step_id stay in the payload (Gaps G1): the envelope gains exactly three fields.
    assert set(RunEvent.model_fields) - set(Event.model_fields) == {"run_id", "seq", "epoch"}
    assert e.payload == {"step_id": "stp_1"}


@pytest.mark.parametrize("field", ["seq", "epoch"])
@pytest.mark.parametrize("value", [0, -1])
def test_run_event_seq_and_epoch_start_at_one(field: str, value: int):
    with pytest.raises(ValidationError):
        run_event(**{field: value})


def test_run_event_keeps_the_event_rules():
    with pytest.raises(ValidationError):
        run_event(type="RunStarted")
    with pytest.raises(ValidationError):
        run_event(tenant_id=None)


@pytest.mark.parametrize("raw", ["", "7", "1.", ".7", "1.7.2", "a.b", "-1.7", "1.7 ", "1,7"])
def test_parse_cursor_refuses_malformed(raw: str):
    with pytest.raises(ApiError) as e:
        parse_cursor(raw)
    assert e.value.code == "run.event_cursor_invalid" and e.value.status == 400


@pytest.mark.parametrize(
    "raw",
    [
        " 1.7",
        "+1.7",
        "1.+7",
        "1._7",
        "1.7\n",
        "١.٧",  # Arabic-Indic digits: str.isdigit() says yes, a cursor is ASCII only
        "1.0x7",
        f"{2**63}.1",  # past a Postgres bigint: refused here, never a 500 at the database
        f"1.{2**63}",
        "1" * 100 + ".1",
    ],
)
def test_parse_cursor_refuses_other_non_integers(raw: str):
    with pytest.raises(ApiError) as e:
        parse_cursor(raw)
    assert e.value.code == "run.event_cursor_invalid" and e.value.status == 400


@pytest.mark.parametrize(
    ("raw", "cursor"),
    [("1.7", EventCursor(1, 7)), ("0.0", EventCursor(0, 0)), ("12.345", EventCursor(12, 345))],
)
def test_parse_cursor_reads_epoch_then_seq(raw: str, cursor: EventCursor):
    assert parse_cursor(raw) == cursor
    assert format_cursor(parse_cursor(raw)) == raw
    assert parse_cursor(raw).epoch == cursor.epoch and parse_cursor(raw).seq == cursor.seq


def test_parse_cursor_largest_bigint_round_trips():
    top = 2**63 - 1
    assert parse_cursor(f"{top}.{top}") == EventCursor(top, top)


def test_event_cursor_invalid_has_the_contract_text_in_en_and_es():
    # M09 section 5, typed by hand so a changed character in either catalogue fails here.
    assert load_messages("en")["run.event_cursor_invalid"] == "The event position is not valid."
    assert load_messages("es")["run.event_cursor_invalid"] == "La posición del evento no es válida."
