# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M09's phase 4 step-work value types: how a stored-item reference travels over JSON.

``StepAssignment.resolved_settings`` is one of three shapes — a list aligned with ``items``, one
shared dict, or an ``ItemsRef`` (section 2 *Step work*, P4S-25). Two of them are JSON objects, so
the union needs a tag to tell them apart: without one the reference arrives as a plain dict and
every consumer has to guess from its key set (oaf-kernel#198, reported by oaf-box#31).
"""

import json
from collections import deque
from collections.abc import Callable
from typing import Any

import jsonschema
import pytest
from pydantic import BaseModel, ConfigDict, ValidationError

from oaf_kernel.contracts.m08_workflows import NodeKindRef
from oaf_kernel.contracts.m09_orchestrator import (
    ITEMS_REF_KIND,
    STEP_CONNECTION_HEADER,
    STEP_ERROR_CODES,
    STEP_EXCEPTION_TYPE_MAX_LENGTH,
    STEP_EXCEPTION_TYPE_PATTERN,
    ItemsRef,
    StepAssignment,
    StepError,
    StepResult,
    StepRoute,
    ToolPin,
    is_step_exception_type,
    step_exception_type,
)
from oaf_kernel.testing.m09_orchestrator import _step_error as _planted_step_error

_REF = ItemsRef(file_id="file_0abc", count=3, size_bytes=30)
#: The same reference as a payload written before the tag existed.
_UNTAGGED = {"file_id": "file_0abc", "count": 3, "size_bytes": 30}


def _assignment(
    *,
    items: Any = None,
    resolved_settings: Any,
) -> StepAssignment:
    return StepAssignment(
        step_id="stp_0abc",
        node_id="set_fields",
        node_kind=NodeKindRef(slug="data.set", version=1),
        mode="per_item",
        items=[{"n": 1}] if items is None else items,
        resolved_settings=resolved_settings,
        tool=None,
        code=None,
        attempt=1,
        timeout_s=300,
        item_reference_threshold_bytes=1024,
        connection_id=None,
    )


def test_items_ref_carries_a_kind_tag_with_a_default() -> None:
    """The tag is additive: every existing construction stays valid and dumps the tag."""
    assert ITEMS_REF_KIND == "items_ref"
    assert _REF.kind == ITEMS_REF_KIND
    assert _REF.model_dump()["kind"] == ITEMS_REF_KIND
    # A reference read back from JSON that predates the tag still validates.
    assert ItemsRef.model_validate({"file_id": "file_0abc", "count": 3, "size_bytes": 30}) == _REF
    with pytest.raises(ValidationError):
        ItemsRef(file_id="file_0abc", count=3, size_bytes=30, kind="something_else")  # type: ignore[arg-type]


def test_resolved_settings_keeps_an_items_ref_over_json() -> None:
    """The done-when of oaf-kernel#198: an ``ItemsRef`` round-trips as an ``ItemsRef``."""
    assignment = _assignment(items=_REF, resolved_settings=_REF)
    back = StepAssignment.model_validate_json(assignment.model_dump_json())
    assert isinstance(back.resolved_settings, ItemsRef)
    assert back.resolved_settings == _REF
    assert isinstance(back.items, ItemsRef)  # never ambiguous: a list is not an object
    assert back == assignment


def test_resolved_settings_keeps_an_items_ref_through_python_objects() -> None:
    assignment = _assignment(items=_REF, resolved_settings=_REF)
    back = StepAssignment.model_validate(assignment.model_dump())
    assert isinstance(back.resolved_settings, ItemsRef)
    assert back == assignment


@pytest.mark.parametrize(
    "settings",
    [
        [{"fields": {"ok": True}}, {"fields": {"ok": False}}],
        {"fields": {"ok": True}},
        {},
        [],
        # A shared setting may legitimately hold a key an untagged reference would have had;
        # only the tag decides, so this stays a plain dict.
        {"file_id": "file_0abc", "count": 3, "size_bytes": 30},
    ],
)
def test_inline_resolved_settings_round_trip_unchanged(settings: Any) -> None:
    assignment = _assignment(resolved_settings=settings)
    back = StepAssignment.model_validate_json(assignment.model_dump_json())
    assert back.resolved_settings == settings
    assert not isinstance(back.resolved_settings, ItemsRef)
    assert back == assignment


def test_a_tagged_resolved_settings_that_is_not_a_reference_is_refused() -> None:
    """The tag is authoritative: a mis-shaped reference fails loudly, never as a dict."""
    assignment = _assignment(resolved_settings={"fields": {"ok": True}})
    broken = assignment.model_dump()
    broken["resolved_settings"] = {"kind": ITEMS_REF_KIND, "fields": {"ok": True}}
    with pytest.raises(ValidationError):
        StepAssignment.model_validate(broken)


def test_step_result_outputs_keep_their_items_ref_over_json() -> None:
    """A port's items are a list or a reference, never two objects, so this holds on the untagged
    union too. It is here so that stays true: it is the reason ``outputs`` needs no tag, and it
    fails if a later change makes either arm an object."""
    result = StepResult(
        status="succeeded",
        outputs={"main": [{"n": 1}], "big": _REF},
        error=None,
        duration_ms=5,
        tokens=None,
    )
    back = StepResult.model_validate_json(result.model_dump_json())
    assert back.outputs["main"] == [{"n": 1}]
    assert isinstance(back.outputs["big"], ItemsRef)
    assert back == result


@pytest.mark.parametrize("mode", ["validation", "serialization"])
@pytest.mark.parametrize(
    "settings",
    [
        [{"fields": {"ok": True}}],
        {"fields": {"ok": True}},
        {},
        _REF.model_dump(),
        # The two that make the ``oneOf`` exclusive in both directions: a reference carrying the
        # tag must fail the shared arm, and a reference **body** without it must fail the
        # reference arm -- the validator calls that one shared, so the schema has to agree or it
        # refuses a payload the kernel accepts.
        {"kind": ITEMS_REF_KIND, "file_id": "file_0abc", "count": 3, "size_bytes": 30},
        _UNTAGGED,
    ],
)
def test_the_published_schema_accepts_every_shape_exactly_once(settings: Any, mode: Any) -> None:
    """The tag makes pydantic emit ``oneOf``, which demands exactly one matching branch, and a
    bare open object and a reference overlap at both ends. Each value the validator accepts has
    to match exactly one arm, or the published schema and the validator disagree."""
    schema = StepAssignment.model_json_schema(mode=mode)
    arms = schema["properties"]["resolved_settings"]["oneOf"]
    assert len(arms) == 3
    matched = [
        arm
        for arm in arms
        if jsonschema.Draft202012Validator({**arm, "$defs": schema["$defs"]}).is_valid(settings)
    ]
    assert len(matched) == 1, matched


@pytest.mark.parametrize("mode", ["validation", "serialization"])
def test_only_the_tagged_arm_requires_the_tag(mode: Any) -> None:
    """Where the required tag belongs, and where it does not.

    ``resolved_settings``'s reference arm requires it, because an untagged object there is shared
    settings and the discriminator never routes one to the reference. ``ItemsRef`` itself does
    not, because the same model also travels in ``items`` and ``outputs``, plain unions where an
    object is a reference tag or no tag -- requiring it on the model made those two publish a
    schema that rejects a reference written before the tag, which their validators accept.
    """
    schema = StepAssignment.model_json_schema(mode=mode)
    assert schema["$defs"]["ItemsRef"]["required"] == ["file_id", "count", "size_bytes"]
    arms = schema["properties"]["resolved_settings"]["oneOf"]
    assert [arm for arm in arms if arm.get("required") == ["kind"]], arms
    assert ItemsRef.model_validate(_UNTAGGED) == _REF


@pytest.mark.parametrize("mode", ["validation", "serialization"])
def test_the_plain_unions_publish_what_their_validators_accept(mode: Any) -> None:
    """``items`` and ``outputs`` keep an untagged reference, so their schemas must admit one."""
    assignment = _assignment(items=_UNTAGGED, resolved_settings={})
    assert isinstance(assignment.items, ItemsRef)
    schema = StepAssignment.model_json_schema(mode=mode)
    items = jsonschema.Draft202012Validator(
        {**schema["properties"]["items"], "$defs": schema["$defs"]}
    )
    assert items.is_valid(_UNTAGGED)
    assert items.is_valid(_REF.model_dump())

    result = StepResult.model_json_schema(mode=mode)
    outputs = jsonschema.Draft202012Validator(
        {**result["properties"]["outputs"], "$defs": result["$defs"]}
    )
    assert outputs.is_valid({"big": _UNTAGGED})
    assert outputs.is_valid({"big": _REF.model_dump()})


@pytest.mark.parametrize(
    "settings",
    [
        lambda: ({"fields": {"ok": True}},),
        lambda: ({"fields": {"ok": True}} for _ in range(1)),
        lambda: deque([{"fields": {"ok": True}}]),
        lambda: {"only": {"fields": {"ok": True}}}.values(),
    ],
)
def test_an_iterable_of_settings_is_still_coerced_to_the_per_item_list(
    settings: Callable[[], Any],
) -> None:
    """The tag must not narrow what the field accepts, only what it keeps. Measured on the
    untagged union: each of these was taken and coerced to a list, so each still is."""
    assert _assignment(resolved_settings=settings()).resolved_settings == [{"fields": {"ok": True}}]


def test_a_string_is_neither_arm() -> None:
    """A ``str`` is iterable and is not a list of settings; the tag names no arm for it."""
    with pytest.raises(ValidationError):
        _assignment(resolved_settings="fields")


# --- routes (2026-11-29, OpenAgenticFramework#671) ----------------------------------------------
#
# ``StepAssignment`` forbids an unknown key, so a box on a kernel from before ``connection_id``
# refuses an assignment that carries it, and M9's door leaves it out for that box (M09 *Amendments
# (2026-12-26, OpenAgenticFramework#31)*). That such a box reads what is left is asserted against a
# **copy of the model without the field**: the reader that has the field cannot show it.

CONN = "conn_0abc"
ROUTE = StepRoute(route=f"{CONN}.api", base_url="https://api.example.test", connection_id=CONN)
PIN = ToolPin(
    package="oaf/builtin",
    package_version="1.0.0",
    tool_id="http.request",
    schema_version=1,
    identity_digest=None,
)


def _routed(**over: Any) -> StepAssignment:
    fields: dict[str, Any] = {
        "step_id": "stp_0abc",
        "node_id": "call",
        "node_kind": NodeKindRef(slug="tool.call", version=1),
        "mode": "per_item",
        "items": [{"n": 1}],
        "resolved_settings": [{"args": {}}],
        "tool": PIN,
        "code": None,
        "attempt": 1,
        "timeout_s": 300,
        "item_reference_threshold_bytes": 1024,
        "connection_id": CONN,
        "routes": [ROUTE],
    }
    return StepAssignment.model_validate({**fields, **over})


class _StepAssignmentBeforeConnection(BaseModel):
    """``StepAssignment`` as a box on the kernel before ``connection_id`` has it: the same fields
    and the same ``extra="forbid"``, without that one."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    step_id: str
    node_id: str
    node_kind: NodeKindRef
    mode: str
    items: Any
    resolved_settings: Any
    tool: Any
    code: Any
    attempt: int
    timeout_s: int
    item_reference_threshold_bytes: int
    routes: list[StepRoute] = []


def test_an_assignment_that_does_not_name_its_connection_is_refused() -> None:
    """Absent is not "none": a step of a node with no connection says null, in both dumps, and a
    reader given neither refuses, whether or not the step has routes."""
    bare = _assignment(resolved_settings=[{"fields": {"ok": True}}])
    assert bare.connection_id is None
    for step in (bare, _routed()):
        for dump in (step.model_dump(), json.loads(step.model_dump_json())):
            assert dump["connection_id"] == step.connection_id
            assert StepAssignment.model_validate(dump) == step
            del dump["connection_id"]
            with pytest.raises(ValidationError) as refused:
                StepAssignment.model_validate(dump)
            assert [(e["type"], e["loc"]) for e in refused.value.errors()] == [
                ("missing", ("connection_id",))
            ]
    assert "connection_id" in StepAssignment.model_json_schema(mode="validation")["required"]


def test_an_older_box_reads_an_assignment_without_the_connection_and_no_other() -> None:
    bare = _assignment(resolved_settings=[{"fields": {"ok": True}}])
    for step in (bare, _routed()):
        _StepAssignmentBeforeConnection.model_validate(
            step.model_dump(mode="json", exclude={"connection_id"})
        )
        with pytest.raises(ValidationError):
            _StepAssignmentBeforeConnection.model_validate(step.model_dump(mode="json"))


def test_the_connection_header_passes_the_relay() -> None:
    """The relay drops every ``OAF-`` header, so under such a name no box could ever be heard."""
    assert not STEP_CONNECTION_HEADER.lower().startswith(("oaf-", "proxy-", "x-forwarded-"))


def test_an_empty_routes_list_is_left_out_of_both_dumps() -> None:
    bare = _assignment(resolved_settings=[{"fields": {"ok": True}}])
    assert "routes" not in bare.model_dump()
    assert "routes" not in json.loads(bare.model_dump_json())


def test_routes_are_kept_in_both_dumps_when_there_are_any() -> None:
    routed = _routed()
    assert json.loads(routed.model_dump_json())["routes"] == [
        {"route": f"{CONN}.api", "base_url": "https://api.example.test", "connection_id": CONN}
    ]
    assert routed.model_dump()["routes"] == [
        {"route": f"{CONN}.api", "base_url": "https://api.example.test", "connection_id": CONN}
    ]
    assert StepAssignment.model_validate_json(routed.model_dump_json()) == routed


def test_a_route_is_named_for_its_own_connection() -> None:
    """``<connection_id>.<template>``, as ``M05.route_specs`` names a spec."""
    assert ROUTE.route.startswith(f"{CONN}.")
    with pytest.raises(ValidationError):
        StepRoute(route="other.api", base_url="https://api.example.test", connection_id=CONN)


@pytest.mark.parametrize("field", ["route", "base_url", "connection_id"])
def test_no_field_of_a_route_is_an_empty_string(field: str) -> None:
    with pytest.raises(ValidationError):
        StepRoute.model_validate({**ROUTE.model_dump(), field: ""})


def _of(connection_id: str, template: str = "api") -> StepRoute:
    return StepRoute(
        route=f"{connection_id}.{template}",
        base_url="https://api.example.test",
        connection_id=connection_id,
    )


@pytest.mark.parametrize("mine", [CONN, "conn_0def"])
def test_routes_of_two_connections_are_refused_on_one_step(mine: str) -> None:
    with pytest.raises(ValidationError):
        _routed(connection_id=mine, routes=[_of(CONN), _of("conn_0def")])


def test_routes_of_another_connection_are_refused_though_they_agree() -> None:
    """The routes agree with each other and with themselves; the node names another connection."""
    other = "conn_0def"
    wrong = [_of(other), _of(other, "raw")]
    assert _routed(connection_id=other, routes=wrong).routes == wrong
    with pytest.raises(ValidationError, match="the connection its node names"):
        _routed(connection_id=CONN, routes=wrong)


@pytest.mark.parametrize("none", [None, ""])
def test_a_node_that_names_no_connection_carries_no_route(none: str | None) -> None:
    assert _routed(connection_id=none, routes=[]).connection_id == none
    with pytest.raises(ValidationError):
        _routed(connection_id=none)


def test_a_step_may_name_a_connection_and_carry_no_route() -> None:
    """A webhook step published before it had a pin names its connection and has no tool: it must
    still be handed out, to fail ``no_tool_pinned`` in the box as it does today."""
    assert _routed(tool=None, routes=[]).connection_id == CONN
    assert _routed(routes=[]).routes == []


def test_routes_without_a_tool_are_refused() -> None:
    """A node with no tool pin has no connection to route to, so a data step can never arrive
    carrying one."""
    with pytest.raises(ValidationError):
        _routed(tool=None)


def test_a_route_is_frozen_and_forbids_an_unknown_key() -> None:
    with pytest.raises(ValidationError):
        StepRoute.model_validate({**ROUTE.model_dump(), "inject_header": "Authorization"})
    with pytest.raises(ValidationError):
        ROUTE.route = "changed"  # type: ignore[misc]


# ---------------------------------------------------------------- exception_type (oaf-kernel#52)


def _code_error(**details: Any) -> StepError:
    return StepError(code="step.code_error", message="m", item_index=None, details=details)


@pytest.mark.parametrize(
    "value",
    [
        "KeyError",
        "json.decoder.JSONDecodeError",
        "_Private",
        "a.b_c.D9",
        "E" * STEP_EXCEPTION_TYPE_MAX_LENGTH,
    ],
)
def test_an_exception_class_name_is_read_from_a_code_error(value: str) -> None:
    assert is_step_exception_type(value)
    assert step_exception_type(_code_error(exception_type=value)) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "E" * (STEP_EXCEPTION_TYPE_MAX_LENGTH + 1),
        "KeyError: 'name'",
        "KeyError\n",
        "Traceback (most recent call last)",
        "9Error",
        "json..JSONDecodeError",
        ".KeyError",
        "KeyError.",
        "módulo.Error",
        None,
        42,
        ["KeyError"],
    ],
)
def test_anything_but_a_bounded_class_name_reads_as_absent(value: object) -> None:
    assert not is_step_exception_type(value)
    assert step_exception_type(_code_error(exception_type=value)) is None


def test_exception_type_is_read_only_on_a_code_error() -> None:
    assert step_exception_type(_code_error()) is None
    for code in STEP_ERROR_CODES:
        if code == "step.code_error":
            continue
        error = StepError(
            code=code, message="m", item_index=0, details={"exception_type": "KeyError"}
        )
        assert step_exception_type(error) is None


def test_exception_type_round_trips_over_json_and_stays_optional() -> None:
    error = _code_error(exception_type="json.decoder.JSONDecodeError")
    again = StepError.model_validate_json(error.model_dump_json())
    assert again.details == {"exception_type": "json.decoder.JSONDecodeError"}
    assert step_exception_type(again) == "json.decoder.JSONDecodeError"
    bare = StepError.model_validate({"code": "step.code_error", "message": "m", "item_index": 0})
    assert bare.details == {}


def test_the_pattern_constant_is_the_agreed_one() -> None:
    assert STEP_EXCEPTION_TYPE_PATTERN == r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$"
    assert STEP_EXCEPTION_TYPE_MAX_LENGTH == 128


def test_the_planted_code_step_failure_carries_its_exception_type() -> None:
    planted = _planted_step_error(None)
    assert step_exception_type(planted) == "KeyError"
