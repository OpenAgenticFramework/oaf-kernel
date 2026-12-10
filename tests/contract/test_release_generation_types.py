# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Release generation types (OpenAgenticFramework#33, #34, #35; rulings U6-8, U6-11, U6-12).

M07's descriptor functions over a given set, M05's generation types, the generation on
``RunPins`` and the frozen objects, and the two migration refusal codes.
"""

import json
from datetime import UTC, datetime

import pytest
from pydantic import ConfigDict, ValidationError, create_model

from oaf_kernel.contracts.m05_tools import (
    GenerationCollection,
    KeptGeneration,
    PlatformPackage,
    ReleaseGeneration,
)
from oaf_kernel.contracts.m06_agents import ERROR_CODES as M06_CODES
from oaf_kernel.contracts.m07_engines import (
    ENGINES_DESCRIPTOR_ENV,
    EngineDescriptor,
    get_engine,
    get_engine_in,
    list_engines_in,
)
from oaf_kernel.contracts.m08_workflows import ERROR_CODES as M08_CODES
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, RunPins
from oaf_kernel.errors import ApiError

GEN_A = "sha256:" + "a1" * 32
GEN_B = "sha256:" + "b2" * 32


def _minimal(image: str) -> EngineDescriptor:
    return EngineDescriptor(engine_id="minimal", version="0.4.0", image_digest=image)


OLD = _minimal("sha256:" + "01" * 32)
NEW = _minimal("sha256:" + "02" * 32)


def test_get_engine_in_answers_from_the_set_it_is_given_not_from_the_environment(
    tmp_path, monkeypatch
) -> None:
    """The process's file names a different image and also the versions the set lacks; the set
    passed in wins, a miss is refused rather than answered from the file, and with the env naming
    a file that does not exist the lookup still answers."""
    other = tmp_path / "engines.json"
    extra = _minimal("sha256:" + "09" * 32).model_copy(update={"version": "9.9.9"})
    other.write_text(
        json.dumps({"engines": [NEW.model_dump(mode="json"), extra.model_dump(mode="json")]})
    )
    monkeypatch.setenv(ENGINES_DESCRIPTOR_ENV, str(other))
    assert get_engine_in((OLD,), "minimal", "0.4.0").image_digest == OLD.image_digest
    # A miss and an empty set are refused, never answered from the file, which holds both.
    for given in ((), (OLD,)):
        with pytest.raises(ApiError) as raised:
            get_engine_in(given, "minimal", "0.4.0" if not given else "9.9.9")
        assert raised.value.code == "engine.not_found"
    assert list_engines_in(()) == []
    monkeypatch.setenv(ENGINES_DESCRIPTOR_ENV, str(tmp_path / "missing.json"))
    assert get_engine_in((OLD,), "minimal", "0.4.0") is OLD
    assert list_engines_in((OLD,)) == [OLD]


def test_two_generations_give_one_engine_version_two_image_digests() -> None:
    gen_a = (OLD,)
    gen_b = (NEW,)
    a = get_engine_in(gen_a, "minimal", "0.4.0")
    b = get_engine_in(gen_b, "minimal", "0.4.0")
    assert a.image_digest != b.image_digest


def test_get_engine_in_refuses_as_get_engine_does() -> None:
    with pytest.raises(ApiError) as theirs:
        get_engine((OLD,), "minimal", "9.9.9")
    with pytest.raises(ApiError) as ours:
        get_engine_in((OLD,), "minimal", "9.9.9")
    assert (ours.value.code, ours.value.status, ours.value.details) == (
        theirs.value.code,
        theirs.value.status,
        theirs.value.details,
    )
    assert ours.value.code == "engine.not_found"
    assert list_engines_in(()) == []


def test_list_engines_in_keeps_the_stored_order_and_is_a_new_list() -> None:
    other = EngineDescriptor(
        engine_id="engine_a.cli", version="1", image_digest="sha256:" + "03" * 32
    )
    stored = (other, OLD)
    listed = list_engines_in(stored)
    assert listed == [other, OLD]
    listed.append(NEW)
    assert stored == (other, OLD)


def _generation(**overrides) -> ReleaseGeneration:
    fields = {
        "generation": GEN_A,
        "engine_descriptors": (OLD,),
        "platform_packages": (
            PlatformPackage(
                publisher="oaf",
                name="assistant",
                version="1.2.0",
                identity_digest="sha256:" + "0c" * 32,
            ),
        ),
        "recorded_at": datetime(2026, 12, 9, tzinfo=UTC),
    }
    fields.update(overrides)
    return ReleaseGeneration(**fields)


def test_a_release_generation_holds_both_halves_and_round_trips() -> None:
    generation = _generation()
    again = ReleaseGeneration.model_validate_json(generation.model_dump_json())
    assert again == generation
    assert get_engine_in(again.engine_descriptors, "minimal", "0.4.0") is not None


@pytest.mark.parametrize(
    "overrides",
    [
        {"generation": "a1" * 32},
        {"generation": "sha256:" + "A1" * 32},
        {"recorded_at": datetime(2026, 12, 9)},
    ],
)
def test_a_release_generation_refuses_a_malformed_id_or_a_naive_time(overrides) -> None:
    with pytest.raises(ValidationError):
        _generation(**overrides)


def test_a_platform_package_refuses_a_digest_that_is_not_sha256() -> None:
    with pytest.raises(ValidationError):
        PlatformPackage(publisher="oaf", name="builtin", version="1", identity_digest="md5:00")


def test_a_kept_generation_names_at_least_one_known_reason() -> None:
    KeptGeneration(generation=GEN_A, reasons=("current", "run"))
    for reasons in ((), ("because",)):
        with pytest.raises(ValidationError):
            KeptGeneration(generation=GEN_A, reasons=reasons)
    collection = GenerationCollection(
        collected=(GEN_B,),
        kept=(KeptGeneration(generation=GEN_A, reasons=("current",)),),
        unreferenced_images=("sha256:" + "01" * 32,),
    )
    assert GenerationCollection.model_validate_json(collection.model_dump_json()) == collection


def _pins(**overrides) -> RunPins:
    fields = {
        "definition": DefinitionRef(kind="agent", id="agt_1", version=1),
        "packages": [],
        "image_versions": {"minimal@0.4.0": "sha256:" + "01" * 32},
        "expression_language_version": None,
    }
    fields.update(overrides)
    return RunPins(**fields)


def test_run_pins_carry_the_generation_and_leave_it_out_while_none() -> None:
    """A dump with no generation is the dump an older kernel wrote, so a reader pinned to it,
    which forbids extra fields, still reads it."""
    old_pins = create_model(
        "OldRunPins",
        __config__=ConfigDict(frozen=True, extra="forbid"),
        **{
            name: (info.annotation, info)
            for name, info in RunPins.model_fields.items()
            if name != "release_generation"
        },
    )
    unset = _pins()
    assert unset.release_generation is None
    for dumped in (unset.model_dump(), json.loads(unset.model_dump_json())):
        assert "release_generation" not in dumped
        old_pins.model_validate(dumped)
    pinned = _pins(release_generation=GEN_A)
    assert pinned.model_dump()["release_generation"] == GEN_A
    assert RunPins.model_validate_json(pinned.model_dump_json()) == pinned
    with pytest.raises(ValidationError):
        old_pins.model_validate(json.loads(pinned.model_dump_json()))
    with pytest.raises(ValidationError):
        _pins(release_generation="latest")


def test_run_pins_still_read_image_versions_recorded_before_the_amendment() -> None:
    """The values are not checked, so pins recorded with a tag still read."""
    assert _pins(image_versions={"workflow": "0.7.1"}).image_versions == {"workflow": "0.7.1"}


def test_the_migration_refusals_are_409() -> None:
    assert M06_CODES["agent.migration_refused"] == 409
    assert M08_CODES["workflow.migration_refused"] == 409
