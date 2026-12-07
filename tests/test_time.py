# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

from datetime import UTC, datetime, timedelta, timezone

from oaf_kernel.time import isoformat_z, utcnow


def test_utcnow_is_aware_utc():
    assert utcnow().tzinfo is UTC


def test_isoformat_z_uses_z_suffix():
    assert isoformat_z(datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)) == "2026-01-02T03:04:05Z"


def test_isoformat_z_converts_other_zones():
    d = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone(timedelta(hours=2)))
    assert isoformat_z(d) == "2026-01-02T01:04:05Z"


def test_isoformat_z_rejects_naive():
    import pytest

    with pytest.raises(ValueError):
        isoformat_z(datetime(2026, 1, 2))
