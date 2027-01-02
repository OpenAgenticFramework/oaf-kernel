# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every contract suite against its contract's whole section 7, by name and by exact count.

``section_7/names.txt`` is a copy of the names in the contracts, which are in another repository;
``.github/workflows/section-7.yml`` fails when the copy is out of date. ``section_7/accounts.yaml``
says where each name the suites do not hold is. Every name is in exactly one place, so a name added
to a section 7, dropped from it, or dropped from a suite fails here.

This compares names. It does not say that a test proves what the contract says about it, and it
cannot see a rule section 7 states without naming a test.
"""

import importlib
import importlib.util
import pkgutil
import re
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

import oaf_kernel.testing
from oaf_kernel.testing.harness import DEFERRED, SUITES, _test_names

for _info in pkgutil.iter_modules(oaf_kernel.testing.__path__):
    importlib.import_module(f"oaf_kernel.testing.{_info.name}")

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).parent / "section_7"
ACCOUNTS: dict[str, dict[str, Any]] = yaml.safe_load((HERE / "accounts.yaml").read_text())
#: Contracts with a section 7 and no suite in this package: templates (phase 5) and the UI shell.
NO_SUITE = {"M14", "M16"}
KEYS = {"count", "kernel_tests", "other_suites", "elsewhere", "retracted", "owed", "beyond"}


def _contract_of(module: str) -> str | None:
    found = re.match(r"oaf_kernel\.testing\.m(\d\d)_", module)
    return f"M{found[1]}" if found else None


def _section_7() -> dict[str, set[str]]:
    names: dict[str, set[str]] = {}
    for line in (HERE / "names.txt").read_text().splitlines():
        contract, name = line.split()
        names.setdefault(contract, set()).add(name)
    return names


def _written() -> dict[str, set[str]]:
    written: dict[str, set[str]] = {}
    for suite in SUITES.values():
        if (contract := _contract_of(suite.__module__)) is not None:
            written.setdefault(contract, set()).update(_test_names(suite))
    return written


def _deferred(contract: str) -> set[str]:
    return {
        n for module, names in DEFERRED.items() if _contract_of(module) == contract for n in names
    }


def reconcile(
    names: set[str], written: set[str], deferred: set[str], account: Mapping[str, Any]
) -> list[str]:
    """What is wrong between a section 7 and its suites; empty when every name has one place."""
    places: dict[str, list[str]] = {
        "written": sorted(written & names),
        "deferred": sorted(deferred),
        **{k: account.get(k, []) for k in ("kernel_tests", "other_suites", "retracted", "owed")},
        **{f"elsewhere: {repo}": held for repo, held in account.get("elsewhere", {}).items()},
    }
    held = [name for place in places.values() for name in place]
    beyond = account.get("beyond", [])
    problems = [f"in no place: {n}" for n in sorted(names - set(held))]
    problems += [f"not in section 7: {n}" for n in sorted(set(held) - names)]
    problems += [f"in more than one place: {n}" for n in sorted(set(held)) if held.count(n) > 1]
    problems += [f"suite test not in section 7: {n}" for n in sorted(written - names - set(beyond))]
    problems += [f"beyond, but no suite test: {n}" for n in sorted(set(beyond) - written)]
    problems += [f"beyond, but in section 7: {n}" for n in sorted(set(beyond) & names)]
    if len(names) != account["count"]:
        problems.append(f"section 7 has {len(names)} names, not {account['count']}")
    return problems


def _problems(contract: str, names: set[str], written: set[str]) -> list[str]:
    return reconcile(names, written, _deferred(contract), ACCOUNTS[contract])


def test_every_contract_with_a_suite_has_an_account() -> None:
    unplaced = [n for n, s in SUITES.items() if s.__module__.startswith("oaf_kernel.testing.")]
    assert [n for n in unplaced if _contract_of(SUITES[n].__module__) is None] == []
    assert set(ACCOUNTS) == set(_written())
    assert set(_section_7()) == set(ACCOUNTS) | NO_SUITE and not set(ACCOUNTS) & NO_SUITE
    assert all(set(account) <= KEYS for account in ACCOUNTS.values())


@pytest.mark.parametrize("contract", sorted(ACCOUNTS))
def test_a_contracts_suites_reconcile_with_its_section_7(contract: str) -> None:
    assert _problems(contract, _section_7()[contract], _written()[contract]) == []


@pytest.mark.parametrize("contract", sorted(ACCOUNTS))
def test_a_name_added_or_removed_on_either_side_is_found(contract: str) -> None:
    names, written = _section_7()[contract], _written()[contract]
    count = ACCOUNTS[contract]["count"]
    held = sorted(names & written)[0]
    assert _problems(contract, names | {"test_planted"}, written) == [
        "in no place: test_planted",
        f"section 7 has {count + 1} names, not {count}",
    ]
    assert _problems(contract, names - {held}, written) == [
        f"suite test not in section 7: {held}",
        f"section 7 has {count - 1} names, not {count}",
    ]
    assert _problems(contract, names, written - {held}) == [f"in no place: {held}"]
    assert _problems(contract, names, written | {"test_planted"}) == [
        "suite test not in section 7: test_planted"
    ]


def test_the_places_this_repository_can_check_hold_the_names() -> None:
    kernel = {
        name
        for file in (ROOT / "tests").rglob("test_*.py")
        for name in re.findall(r"^(?:async )?def (test_\w+)\(", file.read_text(), re.M)
    }
    written = _written()
    for contract, account in ACCOUNTS.items():
        assert set(account.get("kernel_tests", [])) <= kernel, contract
        others = {n for other, held in written.items() if other != contract for n in held}
        assert set(account.get("other_suites", [])) <= others, contract


def test_the_owed_names_are_counted() -> None:
    """Section 7 names with no test of that name anywhere. Lower this when one is written."""
    assert {c: len(a["owed"]) for c, a in ACCOUNTS.items() if a.get("owed")} == {
        "M01": 33,
        "M03": 2,
        "M04": 24,
        "M05": 1,
        "M06": 1,
        "M07": 2,
        "M09": 13,
        "M10": 9,
        "M12": 13,
        "M13": 1,
        "M15": 1,
        "M17": 3,
    }


# --- the copy against the contracts --------------------------------------------------------------


@pytest.fixture
def script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    spec = importlib.util.spec_from_file_location("section_7", ROOT / "scripts" / "section_7.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "COPY", tmp_path / "names.txt")
    return module


def _contract(folder: Path, *names: str) -> None:
    listed = "\n".join(f"- `{n}`" for n in names)
    (folder / "M01-planted.md").write_text(
        f"## 6. Fake\n\n`test_before`\n\n## 7. Contract tests\n\n{listed}\n\n### Phase 2\n\n"
        "- `test_last`\n\n## 8. Open\n\n`test_after`\n"
    )


def test_the_copy_fails_when_a_contract_gains_or_loses_a_name(
    script: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _contract(tmp_path, "test_one", "test_two")
    assert script.main([str(tmp_path), "--write"]) == 0
    assert script.COPY.read_text() == "M01 test_last\nM01 test_one\nM01 test_two\n"
    assert script.main([str(tmp_path)]) == 0

    _contract(tmp_path, "test_one", "test_two", "test_three")
    capsys.readouterr()
    assert script.main([str(tmp_path)]) == 1
    assert "added to the contract, not in the copy: M01 test_three" in capsys.readouterr().out

    _contract(tmp_path, "test_one")
    assert script.main([str(tmp_path)]) == 1
    assert "in the copy, not in the contract: M01 test_two" in capsys.readouterr().out


def test_the_copy_check_refuses_to_read_nothing(script: ModuleType, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no contracts"):
        script.main([str(tmp_path)])
    (tmp_path / "M01-planted.md").write_text("## 6. Fake\n")
    with pytest.raises(ValueError, match="names no test"):
        script.main([str(tmp_path)])
