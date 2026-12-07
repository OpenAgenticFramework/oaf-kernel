# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

from pathlib import Path

import pytest

GOLDEN = Path(__file__).parent / "golden"


@pytest.fixture
def golden() -> Path:
    return GOLDEN
