# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``EditLockStoreSuite`` against ``FakeLockStore``, and shows the suite catches a store
without compare-and-set."""

import pytest

from oaf_kernel.editlock import LockState
from oaf_kernel.fakes.editlock import FakeLockStore
from oaf_kernel.testing.editlock import EditLockStoreSuite


class TestEditLockStoreSuiteOnTheFake(EditLockStoreSuite):
    @pytest.fixture
    def lock_store(self) -> FakeLockStore:
        return FakeLockStore()


class _LastWriterWins(FakeLockStore):
    """The bug the suite exists for: load, decide, then write whatever was decided."""

    async def store_if(self, key: str, expected_version: int | None, state: LockState) -> None:
        self._rows[key] = state


@pytest.mark.parametrize(
    "test_name",
    [
        "test_two_concurrent_acquires_exactly_one_wins",
        "test_many_concurrent_acquires_exactly_one_wins",
        "test_concurrent_acquires_of_an_expired_lock_exactly_one_wins",
        "test_store_if_refuses_a_stale_or_unexpected_version",
    ],
)
async def test_the_suite_fails_a_store_without_compare_and_set(test_name: str) -> None:
    with pytest.raises((AssertionError, pytest.fail.Exception)):
        await getattr(EditLockStoreSuite(), test_name)(_LastWriterWins())
