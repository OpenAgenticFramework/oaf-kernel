# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The golden set (ADR 0003 point 8) against the library, one test per case."""

import pytest

from oaf_kernel.expressions import golden

CASES = golden.load()


def test_golden_set_is_whole():
    tags = {c.tag for c in CASES}
    assert {"numbers", "holes", "missing", "regex", "library", "scope", "sandbox", "bounds"} <= tags
    assert {"maps", "functions"} <= tags
    assert len(CASES) == len({c.name for c in CASES}) >= 200


@pytest.mark.parametrize("case", CASES, ids=[c.name for c in CASES])
def test_golden_set_passes(lib, case):
    assert golden.outcome(lib, case) == case.expected, case.name


def test_sandbox_cases_never_return_a_value(lib):
    sandbox = [c for c in CASES if c.tag == "sandbox"]
    assert len(sandbox) >= 16
    for case in sandbox:
        assert golden.outcome(lib, case)[0] == "error", case.name
