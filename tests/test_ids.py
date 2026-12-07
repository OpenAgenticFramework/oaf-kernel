# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import uuid

import pytest

from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, parse_id, to_uuid


def test_new_id_has_prefix_and_sorts_by_time():
    a, b = new_id("run"), new_id("run")
    assert a.startswith("run_") and a < b


def test_many_ids_are_strictly_increasing():
    ids = [new_id("evt") for _ in range(2000)]
    assert ids == sorted(ids) and len(set(ids)) == len(ids)


@pytest.mark.parametrize("prefix", ["a", "toolong", "Run", "ru1", "", "ru_n"])
def test_new_id_rejects_bad_prefix(prefix):
    with pytest.raises(ValueError):
        new_id(prefix)


def test_parse_id_roundtrip():
    value = new_id("ten")
    assert parse_id(value, "ten") == value


@pytest.mark.parametrize("value", ["", "run_" + "a" * 32, "ten_xyz", "ten_" + "A" * 32, "ten"])
def test_parse_id_rejects_wrong_prefix_or_shape(value):
    with pytest.raises(ApiError) as exc:
        parse_id(value, "ten")
    assert exc.value.code == "request.bad_id"
    assert exc.value.status == 400


def test_new_id_is_uuid7():
    u = to_uuid(new_id("run"), "run")
    assert u.version == 7


def test_to_uuid_round_trips_and_refuses_wrong_prefix():
    value = "ten_0190f6a2b3c47d8e9f00112233445566"
    u = to_uuid(value, "ten")
    assert isinstance(u, uuid.UUID) and u.hex == value[4:]
    assert from_uuid(u, "ten") == value
    with pytest.raises(ApiError) as e:
        to_uuid("usr_0190f6a2b3c47d8e9f00112233445566", "ten")
    assert e.value.code == "request.bad_id"


@pytest.mark.parametrize("value", ["", "ten_xyz", "ten_" + "A" * 32, "ten"])
def test_to_uuid_refuses_malformed(value):
    with pytest.raises(ApiError):
        to_uuid(value, "ten")


def test_from_uuid_rejects_bad_prefix():
    with pytest.raises(ValueError):
        from_uuid(uuid.uuid4(), "Ten")


def test_from_uuid_of_new_id_is_identity():
    value = new_id("evt")
    assert from_uuid(to_uuid(value, "evt"), "evt") == value


@pytest.mark.parametrize("prefix", ["Ten", "t", "toolong", "te1", "te_", ""])
def test_to_uuid_and_parse_id_validate_the_prefix_grammar(prefix):
    value = f"{prefix}_" + "a" * 32
    with pytest.raises(ApiError) as e:
        to_uuid(value, prefix)
    assert e.value.code == "request.bad_id"
    with pytest.raises(ApiError):
        parse_id(value, prefix)
