# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Compare this repository's copy of the contracts' section 7 test names with the contracts.

The contracts live in the OpenAgenticFramework repository, so the suite cannot read them. It reads
``tests/contract/section_7/names.txt`` instead, and ``.github/workflows/section-7.yml`` runs this
script against the contracts on that repository's default branch.

Usage:
    python3 -I scripts/section_7.py <contracts dir>           fail when the copy differs
    python3 -I scripts/section_7.py <contracts dir> --write   refresh the copy

A name is every ``test_...`` in backticks between ``## 7.`` and the next ``## `` heading, prose and
retired names included: ``tests/contract/section_7/accounts.yaml`` says what each one is. What this
cannot see is a rule section 7 states without naming a test for it.
"""

import re
import sys
from pathlib import Path

COPY = Path(__file__).resolve().parents[1] / "tests" / "contract" / "section_7" / "names.txt"
_SECTION = re.compile(r"^## 7\..*?(?=^## |\Z)", re.M | re.S)
_NAME = re.compile(r"`(test_[a-z0-9_]+)`")


def names_in(contracts: Path) -> list[str]:
    """``M01 test_name`` for every section 7 name, sorted. Raises when there is nothing to read."""
    files = sorted(contracts.glob("M[0-9][0-9]-*.md"))
    if not files:
        raise ValueError(f"no contracts in {contracts}")
    lines: set[str] = set()
    for file in files:
        section = _SECTION.search(file.read_text(encoding="utf-8"))
        found = set(_NAME.findall(section.group())) if section else set()
        if not found:
            raise ValueError(f"{file.name} names no test in a section 7")
        lines |= {f"{file.name[:3]} {name}" for name in found}
    return sorted(lines)


def main(argv: list[str]) -> int:
    write = "--write" in argv
    [contracts] = [a for a in argv if a != "--write"]
    now = names_in(Path(contracts))
    if write:
        COPY.write_text("\n".join(now) + "\n", encoding="utf-8")
        print(f"{len(now)} names written")
        return 0
    held = COPY.read_text(encoding="utf-8").split("\n")[:-1]
    for line in sorted(set(now) - set(held)):
        print(f"added to the contract, not in the copy: {line}")
    for line in sorted(set(held) - set(now)):
        print(f"in the copy, not in the contract: {line}")
    if held != now:
        print("Refresh the copy with --write, then account for each name in accounts.yaml.")
        return 1
    print(f"{len(now)} names, the same as the contracts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
