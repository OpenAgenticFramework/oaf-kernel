# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import pytest
from pydantic import ValidationError

from oaf_kernel.context import Actor
from oaf_kernel.events import Event
from oaf_kernel.time import utcnow


def make(type_: str) -> Event:
    return Event(
        id="evt_1",
        tenant_id="ten_a",
        type=type_,
        time=utcnow(),
        actor=Actor(kind="system", id="sys"),
        payload={"a": 1},
    )


def test_event_type_naming():
    assert make("run.step.started").schema_version == 1
    with pytest.raises(ValidationError):
        make("RunStarted")


@pytest.mark.parametrize(
    "bad", ["run.started", "run.step.started.x", "Run.step.started", "run.step.", "", "run.1.x"]
)
def test_event_type_rejects(bad):
    with pytest.raises(ValidationError):
        make(bad)


def test_event_type_accepts_underscores():
    make("tool_call.step_item.rate_limited")


def test_event_time_must_be_aware_and_is_utc():
    from datetime import UTC, datetime, timedelta, timezone

    with pytest.raises(ValidationError):
        Event(
            id="e",
            tenant_id="t",
            type="a.b.c",
            time=datetime(2026, 1, 1),
            actor=Actor(kind="system", id="s"),
            payload={},
        )
    e = Event(
        id="e",
        tenant_id="t",
        type="a.b.c",
        time=datetime(2026, 1, 1, 2, tzinfo=timezone(timedelta(hours=2))),
        actor=Actor(kind="system", id="s"),
        payload={},
    )
    assert e.time == datetime(2026, 1, 1, 0, tzinfo=UTC) and e.time.utcoffset() == timedelta(0)


def test_installation_event_has_no_tenant():
    kw = dict(
        id="evt_1", type="a.b.c", time=utcnow(), actor=Actor(kind="system", id="s"), payload={}
    )
    assert Event(scope="installation", tenant_id=None, **kw).tenant_id is None  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Event(scope="installation", tenant_id="ten_a", **kw)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Event(tenant_id=None, **kw)  # type: ignore[arg-type]
    assert Event(tenant_id="ten_a", **kw).scope == "tenant"  # type: ignore[arg-type]
