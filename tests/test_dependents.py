# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""`dependents.yaml`: the repositories that pin the kernel (ADR 0021 points 6 and 7).

The fan-out (P1-38) and the manual tag gate (docs/RELEASING.md) both read this file, so a malformed
entry is a dependent that silently goes untested. The checks below fail loudly on anything outside
the schema `{dependents: [{repo: str, workflow: str}]}` rather than skipping it.
"""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
DEPENDENTS = ROOT / "dependents.yaml"

# A repository name inside the OpenAgenticFramework organization, and a workflow file name.
REPO_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
WORKFLOW_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml")


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that refuses a mapping with a repeated key instead of keeping the last one."""


def _construct_unique_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    keys = [loader.construct_object(k) for k, _ in node.value]
    repeated = sorted({str(k) for k in keys if keys.count(k) > 1})
    if repeated:
        raise yaml.constructor.ConstructorError(
            None, None, f"repeated keys {repeated}", node.start_mark
        )
    return loader.construct_mapping(node)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def load_dependents(text: str) -> list[dict[str, str]]:
    """Parse and validate the file's text; raise ValueError on anything outside the schema."""
    data = yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506 - a SafeLoader subclass
    if not isinstance(data, dict) or set(data) != {"dependents"}:
        raise ValueError(f"top level must be exactly {{dependents: [...]}}, got {data!r}")
    entries = data["dependents"]
    if not isinstance(entries, list) or not entries:
        raise ValueError("dependents must be a non-empty list")
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"repo", "workflow"}:
            raise ValueError(f"each entry must have exactly repo and workflow, got {entry!r}")
        repo, workflow = entry["repo"], entry["workflow"]
        if not isinstance(repo, str) or not REPO_NAME.fullmatch(repo):
            raise ValueError(f"repo must be a bare repository name, got {repo!r}")
        if repo == "oaf-kernel":
            raise ValueError("the kernel is not its own dependent")
        if not isinstance(workflow, str) or not WORKFLOW_FILE.fullmatch(workflow):
            raise ValueError(f"workflow must be a workflow file name, got {workflow!r}")
    repos = [e["repo"] for e in entries]
    if len(set(repos)) != len(repos):
        raise ValueError(f"repeated repo in {repos}")
    if repos != sorted(repos):
        raise ValueError(f"entries must be sorted by repo, got {repos}")
    return entries


def test_dependents_file_is_valid_and_sorted():
    entries = load_dependents(DEPENDENTS.read_text(encoding="utf-8"))
    # Every dependent runs the same nightly contract workflow (ADR 0021 point 7).
    assert {e["workflow"] for e in entries} == {"kernel-contract.yml"}


_ENTRY = "  - repo: {}\n    workflow: kernel-contract.yml\n"


def test_dependents_schema_accepts_two_sorted_entries():
    text = "dependents:\n" + _ENTRY.format("oaf-api") + _ENTRY.format("oaf-runner")
    assert [e["repo"] for e in load_dependents(text)] == ["oaf-api", "oaf-runner"]


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("", id="empty-file"),
        pytest.param("dependents: []\n", id="empty-list"),
        pytest.param(
            "dependents:\n" + _ENTRY.format("oaf-runner") + _ENTRY.format("oaf-api"), id="unsorted"
        ),
        pytest.param(
            "dependents:\n" + _ENTRY.format("oaf-api") + _ENTRY.format("oaf-api"),
            id="repeated-repo",
        ),
        pytest.param("dependents:\n" + _ENTRY.format("oaf-api") + "other: 1\n", id="extra-top-key"),
        pytest.param(
            "dependents:\n" + _ENTRY.format("oaf-api") + "dependents:\n" + _ENTRY.format("oaf-zz"),
            id="repeated-top-key",
        ),
        pytest.param(
            "dependents:\n" + _ENTRY.format("oaf-api") + "    ref: main\n", id="extra-key"
        ),
        pytest.param("dependents:\n  - repo: oaf-api\n", id="missing-workflow"),
        pytest.param(
            "dependents:\n  - repo: oaf-api\n    repo: oaf-zz\n    workflow: kernel-contract.yml\n",
            id="repeated-entry-key",
        ),
        pytest.param(
            "dependents:\n" + _ENTRY.format("OpenAgenticFramework/oaf-api"), id="owner-in-repo"
        ),
        pytest.param(
            "dependents:\n  - repo: 5\n    workflow: kernel-contract.yml\n", id="non-string"
        ),
        pytest.param(
            "dependents:\n  - repo: oaf-api\n    workflow: .github/workflows/kernel-contract.yml\n",
            id="workflow-path",
        ),
        pytest.param("dependents:\n" + _ENTRY.format("oaf-kernel"), id="self"),
        pytest.param("dependents: !!python/object/apply:os.getcwd []\n", id="python-tag"),
    ],
)
def test_dependents_schema_refuses(text):
    with pytest.raises((ValueError, yaml.YAMLError)):
        load_dependents(text)
