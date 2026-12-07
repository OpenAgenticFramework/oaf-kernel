# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EditLockStoreSuite``: what every ``oaf_kernel.editlock.LockStore`` must do (P3-0a, P3S-9).

The kernel's lock operations are exclusive only if the store's ``store_if`` is a real
compare-and-set. This suite holds a store to it: a dependent (oaf-api's M06 store now, M08's in
phase 4) subclasses it and overrides the ``lock_store`` fixture to return an empty store, backed by
its real tables. The centre of it is ``test_two_concurrent_acquires_exactly_one_wins``: several
callers race for a free lock and exactly one gets ``Acquire``.

A real store must run each call in its own transaction (or connection), so the calls of
``asyncio.gather`` really overlap. Importing this module needs ``pytest``.
"""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from oaf_kernel.editlock import (
    LOCK_LEASE,
    Acquire,
    LockConflict,
    LockState,
    LockStore,
    Refuse,
    Renew,
    acquire,
    renew,
    take_over,
)

__all__ = ["EditLockStoreSuite"]

T0 = datetime(2026, 11, 18, 12, 0, tzinfo=UTC)
KEY = "agent:lock-suite"
RACERS = ("usr_a", "usr_b", "usr_c", "usr_d", "usr_e")


class EditLockStoreSuite:
    """Subclass as ``Test…`` and override ``lock_store``."""

    @pytest.fixture
    def lock_store(self) -> LockStore:
        raise NotImplementedError("override the lock_store fixture with an empty store")

    async def test_store_if_round_trips_the_state(self, lock_store: LockStore) -> None:
        state = LockState("usr_a", T0, T0 + timedelta(seconds=5), 1)
        assert await lock_store.load(KEY) is None
        await lock_store.store_if(KEY, None, state)
        assert await lock_store.load(KEY) == state

    async def test_store_if_refuses_a_stale_or_unexpected_version(
        self, lock_store: LockStore
    ) -> None:
        first = LockState("usr_a", T0, T0, 1)
        await lock_store.store_if(KEY, None, first)
        with pytest.raises(LockConflict):  # "only if absent", but a lock is stored
            await lock_store.store_if(KEY, None, LockState("usr_b", T0, T0, 1))
        with pytest.raises(LockConflict):  # a version nobody stored
            await lock_store.store_if(KEY, 7, LockState("usr_b", T0, T0, 8))
        assert await lock_store.load(KEY) == first  # a refused write changed nothing
        second = LockState("usr_b", T0, T0, 2)
        await lock_store.store_if(KEY, 1, second)
        with pytest.raises(LockConflict):  # the version the first writer loaded is stale now
            await lock_store.store_if(KEY, 1, LockState("usr_c", T0, T0, 2))
        assert await lock_store.load(KEY) == second

    async def test_two_concurrent_acquires_exactly_one_wins(self, lock_store: LockStore) -> None:
        results = await asyncio.gather(*(acquire(lock_store, KEY, u, T0) for u in RACERS[:2]))
        await self._exactly_one_won(lock_store, results)

    async def test_many_concurrent_acquires_exactly_one_wins(self, lock_store: LockStore) -> None:
        results = await asyncio.gather(*(acquire(lock_store, KEY, u, T0) for u in RACERS))
        await self._exactly_one_won(lock_store, results)

    async def test_concurrent_acquires_of_an_expired_lock_exactly_one_wins(
        self, lock_store: LockStore
    ) -> None:
        await lock_store.store_if(KEY, None, LockState("usr_old", T0, T0, 1))
        later = T0 + LOCK_LEASE
        results = await asyncio.gather(*(acquire(lock_store, KEY, u, later) for u in RACERS))
        await self._exactly_one_won(lock_store, results)

    async def test_renew_racing_a_takeover_leaves_the_admin_holding_it(
        self, lock_store: LockStore
    ) -> None:
        await lock_store.store_if(KEY, None, LockState("usr_a", T0, T0, 1))
        now = T0 + timedelta(seconds=30)
        renewed, taken = await asyncio.gather(
            renew(lock_store, KEY, "usr_a", now), take_over(lock_store, KEY, "usr_admin", now)
        )
        assert isinstance(taken, Acquire)
        stored = await lock_store.load(KEY)
        assert stored == taken.state
        assert stored.holder_user_id == "usr_admin"
        if isinstance(renewed, Renew):  # the renewal landed first and was then taken over
            assert stored.version == renewed.state.version + 1

    @staticmethod
    async def _exactly_one_won(lock_store: LockStore, results: list[Acquire | Refuse]) -> None:
        winners = [r for r in results if isinstance(r, Acquire)]
        assert len(winners) == 1, f"{len(winners)} callers were told they hold the lock"
        holder = winners[0].state.holder_user_id
        assert all(r == Refuse(holder=holder) for r in results if not isinstance(r, Acquire))
        assert await lock_store.load(KEY) == winners[0].state
