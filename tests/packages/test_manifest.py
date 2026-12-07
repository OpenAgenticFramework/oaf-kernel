# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-extension.json`` v1 (ADR 0002 rule 2): closed, typed, and read without running anything."""

import json
from typing import Any

import pytest

from oaf_kernel.errors import ApiError
from oaf_kernel.packages.manifest import (
    check_platform_version,
    parse_manifest,
    semver_key,
    tool_descriptors,
)
from oaf_kernel.testing.m05_packages import sample_manifest


def _raw(data: Any) -> bytes:
    return json.dumps(data).encode()


def _invalid(raw: bytes) -> None:
    with pytest.raises(ApiError) as raised:
        parse_manifest(raw)
    assert raised.value.code == "package.manifest_invalid"


def _tool(**over: Any) -> dict[str, Any]:
    tool = dict(sample_manifest()["tools"][0])
    tool.update(over)
    return tool


def test_the_sample_manifest_parses():
    manifest = parse_manifest(_raw(sample_manifest()))
    assert (manifest.name, manifest.version, manifest.publisher) == ("acme/echo", "1.0.0", "acme")


@pytest.mark.parametrize(
    "change",
    [
        {"surprise": True},  # closed at the top
        {"tools": [_tool(surprise=True)]},  # closed in a tool
        {"name": "acme"},
        {"name": "Acme/echo"},
        {"version": "1.0"},
        {"version": "1.0.0+build"},
        {"version": "01.0.0"},
        {"manifest_schema_version": 2},
        {"manifest_schema_version": True},
        {"manifest_schema_version": "1"},
        {"runtime": "node"},
        {"architectures": []},
        {"architectures": ["x86_64", "x86_64"]},
        {"python": "py3"},
        {"abi": "win_amd64"},
        {"tools": []},
        {"tools": [_tool(), _tool()]},  # one name twice
        {"tools": [_tool(schema_version=0)]},
        {"tools": [_tool(schema_version=True)]},
        {"tools": [_tool(effect="write")]},
        {"tools": [_tool(input_schema={"type": "no-such-type"})]},
        {"tools": [_tool(hosts=["Example.com"])]},
        {"tools": [_tool(hosts=["10.0.0.1:80"])]},
        {"tools": [_tool(accepts_idempotency_key="yes")]},
        {"tools": [_tool(keywords=["Web"])]},
        {"tools": [_tool(keywords=["read a page"])]},
        {"tools": [_tool(keywords=[f"w{i}" for i in range(17)])]},
        {"tools": [_tool(reconcile_operation="acme.missing")]},
        {"tools": [_tool(reconcile_operation="acme.echo")]},  # itself
        {"tools": [_tool(name="files.read")]},  # outside the publisher's namespace
        {"tools": [_tool(name="globex.echo")]},
        {"tools": [_tool(name="acmex.echo")]},
    ],
)
def test_invalid_manifests_are_refused(change: dict[str, Any]):
    _invalid(_raw({**sample_manifest(), **change}))


def test_a_reconcile_operation_names_another_read_tool():
    writer = _tool(name="acme.send", effect="write_act", reconcile_operation="acme.find")
    reader = _tool(name="acme.find")
    assert parse_manifest(_raw({**sample_manifest(), "tools": [writer, reader]}))
    acting = _tool(name="acme.find", effect="write_act")
    _invalid(_raw({**sample_manifest(), "tools": [writer, acting]}))


def test_repeated_keys_non_json_and_oversize_are_refused():
    _invalid(b'{"name": "acme/echo", "name": "evil/echo"}')
    _invalid(b"not json")
    _invalid(b'{"x": NaN}')
    _invalid(b"\xff\xfe")
    _invalid(b" " * (1 << 20) + b"{}")


def test_tool_descriptors_come_from_the_manifest_with_the_package_fields():
    manifest = parse_manifest(_raw(sample_manifest()))
    (descriptor,) = tool_descriptors(manifest, "sha256:" + "a" * 64)
    assert descriptor.source == "extension"
    assert (descriptor.package, descriptor.package_version, descriptor.identity_digest) == (
        "acme/echo",
        "1.0.0",
        "sha256:" + "a" * 64,
    )
    assert (descriptor.tool_id, descriptor.effect) == ("acme.echo", "read")
    assert descriptor.keywords == ()


def test_a_tools_keywords_reach_its_descriptor():
    """OpenAgenticFramework#598, A4: search reads the descriptor's keywords, so the manifest's
    must arrive there, not stop at the parsed manifest."""
    raw = _raw({**sample_manifest(), "tools": [_tool(keywords=["web", "page"])]})
    (descriptor,) = tool_descriptors(parse_manifest(raw), "sha256:" + "a" * 64)
    assert descriptor.keywords == ("web", "page")


def test_platform_too_old():
    manifest = parse_manifest(_raw({**sample_manifest(), "min_platform_version": "0.6.0"}))
    check_platform_version(manifest, "0.6.0")
    check_platform_version(manifest, "1.0.0")
    with pytest.raises(ApiError) as raised:
        check_platform_version(manifest, "0.5.9")
    assert (raised.value.code, raised.value.status) == ("package.platform_too_old", 409)


def test_semver_precedence():
    ordered = ["0.9.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0", "1.0.1", "1.10.0"]
    assert sorted(ordered, key=semver_key) == ordered


def test_tools_are_named_in_the_publishers_namespace():
    dashed = {**sample_manifest(name="big-co/echo"), "tools": [_tool(name="big_co.echo")]}
    assert parse_manifest(_raw(dashed)).tools[0].name == "big_co.echo"
    # The platform publisher's built-ins keep their established names.
    builtin = {**sample_manifest(name="oaf/builtin"), "tools": [_tool(name="files.read")]}
    assert parse_manifest(_raw(builtin)).tools[0].name == "files.read"
