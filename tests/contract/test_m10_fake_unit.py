# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeRunner`` unit tests: the ``start_box`` refusals, the hooks, and the secret run token.

Expected codes and the constructor's default numbers are typed from ``M10-runner.md`` sections 2, 5
and 6 in the glue repository, not imported from the module under test. Each refusal is paired with
the nearest accepted spec, so a fake that refuses everything fails here too.
"""

import asyncio
from typing import Any

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m10_runner import (
    Box,
    Boxes,
    BoxSpec,
    BoxState,
    Limits,
    RunnerBackend,
    RunnerHealth,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m10_runner import FakeRunner

TENANT = "ten_" + "a" * 32
OTHER = "ten_" + "b" * 32
IMAGE = "ghcr.io/openagenticframework/oaf-box-minimal@sha256:" + "1" * 64
TOKEN = "run-token-planted-7f3c9a"  # planted, never a real credential


def _ctx(tenant: str = TENANT, credential: Any = "run") -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind="run", id="run_" + "c" * 32),
        credential=credential,
        credential_hash=SecretStr("hash-" + tenant),
        source="system",
        request_id="req_1",
    )


def _spec(**overrides: Any) -> BoxSpec:
    fields: dict[str, Any] = {
        "run_id": "run_" + "c" * 32,
        "fencing": 1,
        "kind": "agent",
        "image": IMAGE,
        "limits": {"cpu": 1, "memory_mb": 1024, "disk_mb": 2048, "run_time_s": 3600},
        "run_token": TOKEN,
    }
    fields.update(overrides)
    return BoxSpec.model_validate(fields)


class _Reports:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, int, BoxState, str | None]] = []

    async def __call__(
        self, ctx: TenantContext, run_id: str, fencing: int, state: BoxState, reason: str | None
    ) -> None:
        self.calls.append((ctx.tenant_id, run_id, fencing, state, reason))


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


async def _code(coro: Any) -> str:
    with pytest.raises(ApiError) as caught:
        await coro
    return caught.value.code


def test_fake_satisfies_the_three_protocols() -> None:
    fake = FakeRunner(images=[IMAGE])
    boxes: Boxes = fake
    health: RunnerHealth = fake
    backend: RunnerBackend = fake
    assert boxes is health is backend


def test_constructor_defaults_are_the_contract_numbers() -> None:
    fake = FakeRunner(images=[IMAGE])
    assert fake.default_limits == Limits(cpu=1, memory_mb=1024, disk_mb=2048, run_time_s=3600)
    assert fake.maximum_limits == Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=604800)


def test_start_box_refuses_unknown_image_and_oversized_limits() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE])
        ctx = _ctx()
        box = await fake.start_box(ctx, _spec())
        assert box.status == "running" and box.backend == "fake" and box.fencing == 1

        assert await _code(fake.start_box(ctx, _spec(image=IMAGE + "x"))) == "box.image_not_allowed"
        for name, above in (("cpu", 4.5), ("memory_mb", 8193), ("disk_mb", 20481)):
            limits = {"cpu": 4, "memory_mb": 8192, "disk_mb": 20480, "run_time_s": 604800}
            assert (await fake.start_box(ctx, _spec(limits=limits))).status == "running"
            limits[name] = above
            code = await _code(fake.start_box(ctx, _spec(limits=limits)))
            assert code == "box.limit_above_maximum"
        limits = {"cpu": 1, "memory_mb": 1024, "disk_mb": 2048, "run_time_s": 604801}
        assert await _code(fake.start_box(ctx, _spec(limits=limits))) == "box.limit_above_maximum"

        small = FakeRunner(
            images=[IMAGE],
            maximum_limits=Limits(cpu=1, memory_mb=512, disk_mb=1024, run_time_s=60),
        )
        assert await _code(small.start_box(ctx, _spec())) == "box.limit_above_maximum"

    _run(go())


def test_start_box_refuses_stale_fencing_and_remote_injection() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE])
        ctx = _ctx()
        await fake.start_box(ctx, _spec(fencing=2))
        assert await _code(fake.start_box(ctx, _spec(fencing=1))) == "box.stale_fencing"
        assert (await fake.start_box(ctx, _spec(fencing=3))).fencing == 3
        # Another tenant's run with the same id has its own generations.
        assert (await fake.start_box(_ctx(OTHER), _spec(fencing=1))).fencing == 1

        injected = [{"connection_id": "con_1", "route": None}]
        assert (await fake.start_box(ctx, _spec(fencing=3, injected=injected))).status == "running"
        for remote in ({"runner_group_id": "rgr_1"}, {"runner_labels": ["gpu"]}):
            code = await _code(fake.start_box(ctx, _spec(fencing=3, injected=injected, **remote)))
            assert code == "box.injection_refused_remote"
            assert (await fake.start_box(ctx, _spec(fencing=3, **remote))).status == "running"

    _run(go())


def test_start_box_takes_only_a_run_credential() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE])
        code = await _code(fake.start_box(_ctx(credential="session"), _spec()))
        assert code == "auth.credential_kind_not_accepted"
        assert await fake.check_runner_labels(_ctx(credential="session"), []) == []
        code = await _code(fake.check_runner_labels(_ctx(credential="run"), []))
        assert code == "auth.credential_kind_not_accepted"

    _run(go())


def test_run_token_absent_from_every_return_value() -> None:
    async def go() -> None:
        reports = _Reports()
        fake = FakeRunner(images=[IMAGE], reporter=reports, claim_check=_never_current)
        ctx = _ctx()
        returned: list[Any] = []
        box = await fake.start_box(ctx, _spec())
        returned += [box, await fake.get_box(ctx, box.id)]
        returned.append(await fake.attach_box(ctx, box.run_id, 1))
        returned += [await fake.list_boxes(), await fake.runner_check(), await fake.capacity()]
        returned.append(fake.started[0].limits)
        with pytest.raises(ApiError) as caught:
            await fake.start_box(ctx, _spec(image="other"))
        returned += [caught.value, caught.value.details]
        await fake.crash(box.id, "oom")
        returned += [reports.calls, await fake.sweep(), fake]
        returned.append(fake.started)  # the recorded spec masks the token
        for value in returned:
            for text in (repr(value), str(value)):
                assert TOKEN not in text, text
            dump = getattr(value, "model_dump_json", None)
            if dump is not None:
                assert TOKEN not in dump()
        # Recorded, not dropped: the backend would write it to the box's tmpfs file.
        assert fake.started[0].run_token.get_secret_value() == TOKEN

    _run(go())


def test_stop_box_twice_is_not_an_error() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE])
        ctx = _ctx()
        box = await fake.start_box(ctx, _spec())
        assert len(await fake.list_boxes()) == 1
        await fake.stop_box(ctx, box.id, "run_ended")
        await fake.stop_box(ctx, box.id, "run_ended")
        assert (await fake.get_box(ctx, box.id)).status == "gone"
        assert await fake.list_boxes() == []
        assert await fake.attach_box(ctx, box.run_id, 1) is None
        # An id that names no box (or another tenant's box) is not found, not silently ignored.
        assert await _code(fake.stop_box(ctx, "box_" + "0" * 32, "x")) == "box.not_found"
        other = await fake.start_box(_ctx(OTHER), _spec())
        assert await _code(fake.stop_box(ctx, other.id, "x")) == "box.not_found"
        assert await _code(fake.get_box(ctx, other.id)) == "box.not_found"
        assert (await fake.get_box(_ctx(OTHER), other.id)).status == "running"

    _run(go())


def test_attach_box_only_at_the_current_fencing_and_running() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE], reporter=_Reports())
        ctx = _ctx()
        box = await fake.start_box(ctx, _spec(fencing=2))
        assert await fake.attach_box(ctx, box.run_id, 2) == box
        assert await fake.attach_box(ctx, box.run_id, 3) is None
        assert await fake.attach_box(_ctx(OTHER), box.run_id, 2) is None
        await fake.crash(box.id, "oom")
        assert await fake.attach_box(ctx, box.run_id, 2) is None

    _run(go())


def test_crash_reports_lost_to_the_configured_reporter() -> None:
    async def go() -> None:
        reports = _Reports()
        fake = FakeRunner(images=[IMAGE], reporter=reports)
        ctx = _ctx()
        box = await fake.start_box(ctx, _spec(fencing=4))
        assert reports.calls == []
        await fake.crash(box.id, "oom_killed")
        assert reports.calls == [(TENANT, box.run_id, 4, "lost", "oom_killed")]
        assert (await fake.get_box(ctx, box.id)).status == "stopping"
        assert (await fake.capacity()).failing_boxes == 1
        assert await fake.list_boxes() == []  # the backend object died with the box

        remote = FakeRunner(images=[IMAGE], reporter=reports, runner_id="rnr_1")
        on_it = await remote.start_box(ctx, _spec(fencing=5))
        assert on_it.runner_id == "rnr_1"
        await remote.runner_offline("rnr_2")
        assert len(reports.calls) == 1
        await remote.runner_offline("rnr_1")
        assert reports.calls[-1] == (TENANT, on_it.run_id, 5, "lost", "runner_offline")

        with pytest.raises(ValueError):
            await FakeRunner(images=[IMAGE]).crash(box.id, "x")  # no reporter configured

    _run(go())


async def _never_current(run_id: str, fencing: int) -> bool:
    return False


def test_sweep_returns_only_id_ref_and_reason() -> None:
    async def go() -> None:
        current: set[tuple[str, int]] = set()

        async def claim_check(run_id: str, fencing: int) -> bool:
            return (run_id, fencing) in current

        fake = FakeRunner(images=[IMAGE], claim_check=claim_check)
        ctx = _ctx()
        live = await fake.start_box(ctx, _spec(run_id="run_" + "1" * 32, fencing=1))
        current.add((live.run_id, 1))
        stale = await fake.start_box(ctx, _spec(run_id="run_" + "2" * 32, fencing=1))
        refs = {b.run_id: b.ref for b in await fake.list_boxes()}

        swept = await fake.sweep()
        assert swept == [(stale.id, refs[stale.run_id], "claim_not_current")]
        for row in swept:
            assert type(row) is tuple and len(row) == 3
            assert TENANT not in repr(row) and stale.run_id not in repr(row)
        assert (await fake.get_box(ctx, stale.id)).status == "gone"
        assert (await fake.get_box(ctx, live.id)).status == "running"
        assert [b.run_id for b in await fake.list_boxes()] == [live.run_id]
        assert await fake.sweep() == []  # a swept box is not swept again

        no_check = FakeRunner(images=[IMAGE])
        box = await no_check.start_box(ctx, _spec())
        assert await no_check.sweep() == []
        reports = _Reports()
        crashing = FakeRunner(images=[IMAGE], reporter=reports)
        box = await crashing.start_box(ctx, _spec())
        await crashing.crash(box.id, "oom")
        assert [(r[0], r[2]) for r in await crashing.sweep()] == [(box.id, "stopping")]

    _run(go())


def test_fail_next_rejects_a_code_outside_the_contract() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE])
        ctx = _ctx()
        for code in ("vault.unavailable", "runner.not_found", "auth.forbidden", "box.nope"):
            with pytest.raises(ValueError):
                fake.fail_next("start_box", code)
        with pytest.raises(ValueError):
            fake.fail_next("no_such_operation", "box.start_failed")

        fake.fail_next("start_box", "box.start_failed")
        with pytest.raises(ApiError) as caught:
            await fake.start_box(ctx, _spec())
        assert (caught.value.code, caught.value.status) == ("box.start_failed", 503)
        assert await fake.list_boxes() == []  # an injected failure starts nothing
        box = await fake.start_box(ctx, _spec())  # once only

        fake.fail_next("get_box", "box.not_found")
        assert await _code(fake.get_box(ctx, box.id)) == "box.not_found"
        assert (await fake.get_box(ctx, box.id)).id == box.id

    _run(go())


def test_runner_check_problems_and_capacity() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE], capacity=12)
        check = await fake.runner_check()
        assert check.ok and check.problems == []
        fake.runner_check_problems(["docker_unreachable", "box_reached_host"])
        check = await fake.runner_check()
        assert not check.ok
        assert [p.code for p in check.problems] == ["docker_unreachable", "box_reached_host"]
        assert check.problems[0].message == "Docker socket not reachable."
        with pytest.raises(ValueError):
            fake.runner_check_problems(["not_a_problem"])  # type: ignore[list-item]

        await fake.start_box(_ctx(), _spec())
        cap = await fake.capacity()
        assert (cap.boxes_running, cap.capacity, cap.failing_boxes) == (1, 12, 0)
        assert TENANT not in cap.model_dump_json()

    _run(go())


def test_check_runner_labels_reports_unserved_labels() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE], runner_labels=["linux", "gpu"])
        ctx = _ctx(credential="session")
        assert await fake.check_runner_labels(ctx, ["gpu"]) == []
        assert await fake.check_runner_labels(ctx, ["arm", "gpu", "mac"]) == ["arm", "mac"]

    _run(go())


def test_advance_moves_the_clock_the_boxes_are_stamped_with() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE])
        first: Box = await fake.start_box(_ctx(), _spec())
        fake.advance(90)
        second: Box = await fake.start_box(_ctx(), _spec())
        assert (second.created_at - first.created_at).total_seconds() == 90

    _run(go())


def test_attach_box_follows_the_current_claim_not_only_the_row() -> None:
    """P2-G17: a box is attachable only while its fencing equals the current claim's."""

    async def go() -> None:
        current: set[tuple[str, int]] = set()

        async def claim_check(run_id: str, fencing: int) -> bool:
            return (run_id, fencing) in current

        fake = FakeRunner(images=[IMAGE], claim_check=claim_check)
        ctx = _ctx()
        box = await fake.start_box(ctx, _spec(fencing=1))
        current.add((box.run_id, 1))
        assert await fake.attach_box(ctx, box.run_id, 1) == box
        current.clear()  # the claim moved on, through another runner or a later generation
        assert await fake.attach_box(ctx, box.run_id, 1) is None

    _run(go())


def test_backend_addresses_stay_distinct_after_a_destroy() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE])
        ctx = _ctx()
        a = await fake.start_box(ctx, _spec(run_id="run_" + "a" * 32))
        b = await fake.start_box(ctx, _spec(run_id="run_" + "b" * 32))
        await fake.stop_box(ctx, a.id, "done")
        await fake.start_box(ctx, _spec(run_id="run_" + "c" * 32))
        live = [x.address for x in await fake.list_boxes()]
        assert len(live) == 2 and len(set(live)) == 2, live
        assert b.run_id in {x.run_id for x in await fake.list_boxes()}

    _run(go())


# --- workspace snapshots (oaf-kernel#175) ------------------------------------------------------


class _RefusingStore:
    """An M18 that refuses every store, as one whose storage is down would."""

    async def store_file(
        self, ctx: Any, owner: Any, name: str, content_type: str, data: Any
    ) -> Any:
        raise ApiError("file.storage_unavailable", status=503)


def test_snapshot_without_a_store_or_with_a_failing_one_is_snapshot_failed() -> None:
    async def go() -> None:
        for files in (None, _RefusingStore()):
            fake = FakeRunner(images=[IMAGE], files=files)
            box = await fake.start_box(_ctx(), _spec())
            assert await _code(fake.snapshot_workspace(_ctx(), box.id, 1)) == "box.snapshot_failed"
            assert (await fake.get_box(_ctx(), box.id)).status == "running"

    _run(go())


def test_snapshot_needs_the_run_credential_and_fail_next_reaches_it() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE], files=_RefusingStore())
        box = await fake.start_box(_ctx(), _spec())
        with pytest.raises(ApiError):
            await fake.snapshot_workspace(_ctx(credential="session"), box.id, 1)
        fake.fail_next("snapshot_workspace", "box.not_found")
        assert await _code(fake.snapshot_workspace(_ctx(), box.id, 1)) == "box.not_found"

    _run(go())


def test_a_spec_naming_a_snapshot_the_fake_never_took_starts_nothing() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE])
        snapshot = {"file_id": "file_planted", "digest": "sha256:" + "a" * 64}
        refused = fake.start_box(_ctx(), _spec(workspace_snapshot=snapshot))
        assert await _code(refused) == "box.start_failed"
        assert await fake.list_boxes() == []
        # Control: the same spec without the snapshot starts.
        assert (await fake.start_box(_ctx(), _spec())).status == "running"

    _run(go())


# --- oaf-kernel#179: an engine box carries the run's model calls used ----------------------------


def _engine_spec() -> dict[str, Any]:
    """The smallest spec M9 builds for an engine box of ``_spec``'s run."""
    return {
        "definition": {
            "configuration": {"name": "Planted agent", "prompt": "Answer in one sentence."},
            "model": {
                "model": {"provider_id": "prv_1", "model_name": "model-a"},
                "provider_ids": ["prv_1"],
            },
            "engine_id": "minimal",
            "engine_version": "1",
        },
        "run_id": "run_" + "c" * 32,
        "task_input": {"message": "planted"},
        "routes": [],
        "api_base_url": "http://broker:8081",
    }


def test_an_engine_box_without_model_calls_used_starts_nothing() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE])
        ctx = _ctx()
        code = await _code(fake.start_box(ctx, _spec(engine_spec=_engine_spec())))
        assert code == "box.start_failed"
        assert (fake.started, await fake.list_boxes()) == ([], [])
        # The nearest accepted specs: the same box with a count (0 for a first box, or the steps
        # earlier boxes used), and a box that runs no engine, which needs none.
        for used in (0, 7):
            box = await fake.start_box(
                ctx, _spec(engine_spec=_engine_spec(), model_calls_used=used)
            )
            assert box.status == "running"
            assert fake.started[-1].model_calls_used == used
        assert (await fake.start_box(ctx, _spec())).status == "running"

    _run(go())


# --- oaf-runner#94: a long-lived run's steps are per input ---------------------------------------


class _Counter:
    def __init__(self) -> None:
        self.told: list[tuple[str, str, int, int]] = []

    def begin_input(
        self, tenant_id: str, run_id: str, input_seq: int, model_calls_used: int
    ) -> None:
        self.told.append((tenant_id, run_id, input_seq, model_calls_used))


def test_an_input_seq_without_an_engine_starts_nothing() -> None:
    async def go() -> None:
        fake = FakeRunner(images=[IMAGE])
        assert await _code(fake.start_box(_ctx(), _spec(input_seq=2))) == "box.start_failed"
        assert await fake.list_boxes() == []
        box = await fake.start_box(
            _ctx(), _spec(engine_spec=_engine_spec(), model_calls_used=0, input_seq=2)
        )
        assert fake.started[-1].input_seq == 2 and box.status == "running"

    _run(go())


def test_begin_input_checks_the_box_and_its_fencing_before_it_tells_the_broker() -> None:
    async def go() -> None:
        counter = _Counter()
        fake = FakeRunner(images=[IMAGE], step_counter=counter)
        box = await fake.start_box(_ctx(), _spec(engine_spec=_engine_spec(), model_calls_used=0))
        assert await _code(fake.begin_input(_ctx(), box.id, 2, 1, 0)) == "box.stale_fencing"
        assert await _code(fake.begin_input(_ctx(), "box_planted", 1, 1, 0)) == "box.not_found"
        with pytest.raises(ApiError):
            await fake.begin_input(_ctx(credential="session"), box.id, 1, 1, 0)
        assert counter.told == [] and fake.inputs_begun == []
        await fake.begin_input(_ctx(), box.id, 1, 3, 2)
        assert fake.inputs_begun == [(box.run_id, 3)]
        assert counter.told == [(_ctx().tenant_id, box.run_id, 3, 2)]
        await fake.stop_box(_ctx(), box.id, "done")
        assert await _code(fake.begin_input(_ctx(), box.id, 1, 4, 0)) == "box.not_found"
        fake.fail_next("begin_input", "box.not_found")
        assert len(counter.told) == 1

    _run(go())
