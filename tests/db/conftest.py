# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import pytest
from helpers import KNOWN_HASH, UNKNOWN_HASH, make_ctx

from oaf_kernel.context import TenantContext


@pytest.fixture
def ctx() -> TenantContext:
    return make_ctx(KNOWN_HASH)


@pytest.fixture
def ctx_unknown_hash() -> TenantContext:
    return make_ctx(UNKNOWN_HASH)
