"""The engine run spec's revision (oaf-orchestrator#52).

A published version is pinned to the engine image of its generation, and that image's kernel
refuses any spec field it does not know. So the spec's field list is pinned here, and moving it
means moving ``ENGINE_SPEC_VERSION`` and naming the new fields in ``ENGINE_SPEC_ADDED``, which is
what M9 uses to leave them out for an engine of an older revision.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from oaf_kernel.contracts.m07_engines import (
    ENGINE_SPEC_ADDED,
    ENGINE_SPEC_VERSION,
    EngineDescriptor,
    EngineRunSpec,
    engine_spec_field_paths,
    spec_for_engine,
)

SCHEMA = Path(__file__).with_name("engine_spec_schema.json")
DIGEST = "sha256:" + "a" * 64


def _shape(node: Any) -> Any:
    """The schema less its prose: a docstring edit is not a change an engine sees."""
    if isinstance(node, dict):
        return {k: _shape(v) for k, v in node.items() if k not in ("description", "title")}
    if isinstance(node, list):
        return [_shape(v) for v in node]
    return node


def test_the_spec_shape_is_the_one_this_revision_records() -> None:
    """Names, types and allowed values: an older engine refuses a new field and a new value
    alike. A change here means an older engine may refuse what M9 now writes: move
    ENGINE_SPEC_VERSION and name what was added in ENGINE_SPEC_ADDED, then record the schema
    again (``EngineRunSpec.model_json_schema()`` less descriptions and titles)."""
    current = _shape(EngineRunSpec.model_json_schema())
    recorded = json.loads(SCHEMA.read_text())
    assert current == recorded, (
        "the engine run spec's shape changed: an engine image of an older revision may refuse "
        "it. Move ENGINE_SPEC_VERSION, name the addition in ENGINE_SPEC_ADDED, and record "
        "engine_spec_schema.json again."
    )


def test_each_revision_names_fields_the_spec_has() -> None:
    assert sorted(ENGINE_SPEC_ADDED) == list(range(1, ENGINE_SPEC_VERSION + 1))
    paths = set(engine_spec_field_paths())
    for revision, added in ENGINE_SPEC_ADDED.items():
        assert added, revision
        assert set(added) <= paths, revision


def test_a_descriptor_recorded_before_the_field_reads_as_revision_zero() -> None:
    old = EngineDescriptor(engine_id="minimal", version="0.5.0", image_digest=DIGEST)
    assert old.spec_version == 0


def test_a_descriptor_refuses_a_negative_revision() -> None:
    with pytest.raises(ValidationError):
        EngineDescriptor(engine_id="minimal", version="0.5.0", image_digest=DIGEST, spec_version=-1)


def _document() -> dict:
    return {
        "run_id": "run_1",
        "routes": [
            {
                "route": "provider-p1",
                "base_url": "http://b/c/provider-p1",
                "provider_id": "p1",
                "protocol": "openai_chat",
                "provider_kind": "openai",
            },
            {"route": "conn-c1", "base_url": "http://b/c/conn-c1", "connection_id": "c1"},
        ],
    }


def test_revision_zero_leaves_out_the_route_kind() -> None:
    out = spec_for_engine(_document(), 0)
    assert [sorted(r) for r in out["routes"]] == [
        ["base_url", "protocol", "provider_id", "route"],
        ["base_url", "connection_id", "route"],
    ]


def test_the_current_revision_keeps_every_field_and_the_input_is_not_changed() -> None:
    document = _document()
    assert spec_for_engine(document, ENGINE_SPEC_VERSION) == _document()
    spec_for_engine(document, 0)
    assert document == _document()


def test_a_revision_the_kernel_does_not_know_is_refused() -> None:
    with pytest.raises(ValueError):
        spec_for_engine(_document(), ENGINE_SPEC_VERSION + 1)
