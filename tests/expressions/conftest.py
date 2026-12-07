# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

from collections.abc import Iterator

import pytest

from oaf_kernel.expressions import CelExpressionLibrary
from oaf_kernel.expressions.worker import WorkerPool


@pytest.fixture(scope="session")
def pool() -> Iterator[WorkerPool]:
    p = WorkerPool()
    yield p
    p.close()


@pytest.fixture(scope="session")
def lib(pool: WorkerPool) -> CelExpressionLibrary:
    return CelExpressionLibrary(pool=pool)
