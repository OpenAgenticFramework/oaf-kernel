# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf_kernel.editlock`` (P3-0a; glue M06 section 3 *Edit lock*, P3S-9).

The store contract (compare-and-set, concurrent acquires) is ``EditLockStoreSuite``'s, run in
``tests/contract/test_editlock_fake.py``; this file covers the decisions and the operations' loop.
"""

from datetime import UTC, datetime, timedelta

import pytest

from oaf_kernel.editlock import (
    LOCK_LEASE,
    LOCK_RENEW_EVERY,
    MAX_ATTEMPTS,
    Acquire,
    LockConflict,
    LockState,
    NotHeld,
    Refuse,
    Renew,
    acquire,
    decide_acquire,
    decide_renew,
    decide_takeover,
    is_expired,
    renew,
    take_over,
)
from oaf_kernel.fakes.editlock import FakeLockStore

t0 = datetime(2026, 11, 18, 12, 0, tzinfo=UTC)
KEY = "agent:1"


def s(seconds: float) -> timedelta:
    return timedelta(seconds=seconds)


def test_the_ruled_numbers():
    assert LOCK_LEASE == s(120)
    assert LOCK_RENEW_EVERY == s(30)


def test_lock_acquired_when_free_own_or_expired():
    st = LockState("usr_a", t0, t0)
    assert decide_acquire(None, "usr_b", t0) == Acquire(LockState("usr_b", t0, t0, 1), None)
    own = decide_acquire(st, "usr_a", t0 + s(60))
    # Keeps when it was first taken; decided against version 1, stores version 2.
    assert own == Acquire(LockState("usr_a", t0, t0 + s(60), 2), 1)
    expired = decide_acquire(st, "usr_b", t0 + s(121))
    assert isinstance(expired, Acquire)
    assert expired == Acquire(LockState("usr_b", t0 + s(121), t0 + s(121), 2), 1)


def test_lock_refused_to_other_user_within_lease():
    st = LockState("usr_a", t0, t0)
    assert decide_acquire(st, "usr_b", t0 + s(119)) == Refuse(holder="usr_a")


def test_the_lease_ends_at_exactly_120_seconds_after_the_last_renewal():
    st = LockState("usr_a", t0 - s(500), t0, 4)
    assert not is_expired(st, t0 + s(119.999))
    assert is_expired(st, t0 + s(120))
    assert decide_acquire(st, "usr_b", t0 + s(120)) == Acquire(
        LockState("usr_b", t0 + s(120), t0 + s(120), 5), 4
    )


def test_renewal_extends_the_lease_from_the_renewal():
    st = LockState("usr_a", t0, t0)
    renewed = decide_renew(st, "usr_a", t0 + LOCK_RENEW_EVERY)
    assert renewed == Renew(LockState("usr_a", t0, t0 + s(30), 2), 1)
    # 140 s after it was taken, but only 110 s after the renewal: still held.
    assert decide_acquire(renewed.state, "usr_b", t0 + s(140)) == Refuse(holder="usr_a")


def test_renew_by_non_holder_is_not_held():
    st = LockState("usr_a", t0, t0)
    assert decide_renew(st, "usr_b", t0 + s(10)) == NotHeld()
    assert decide_renew(None, "usr_a", t0) == NotHeld()


def test_a_holder_whose_lease_ran_out_no_longer_holds_it():
    st = LockState("usr_a", t0, t0)
    assert decide_renew(st, "usr_a", t0 + s(120)) == NotHeld()
    # ... and acquiring again works while nobody else has taken it.
    assert isinstance(decide_acquire(st, "usr_a", t0 + s(120)), Acquire)


def test_takeover_always_acquires_for_admin():
    st = LockState("usr_a", t0, t0, 3)
    assert decide_takeover(st, "usr_admin", t0 + s(1)) == Acquire(
        LockState("usr_admin", t0 + s(1), t0 + s(1), 4), 3
    )
    assert decide_takeover(None, "usr_admin", t0) == Acquire(LockState("usr_admin", t0, t0), None)
    after = decide_takeover(st, "usr_admin", t0 + s(1)).state
    assert decide_renew(after, "usr_a", t0 + s(2)) == NotHeld()  # the old holder lost it


def test_naive_times_and_bad_states_are_refused():
    naive = datetime(2026, 11, 18, 12, 0)
    with pytest.raises(ValueError):
        LockState("usr_a", naive, t0)
    with pytest.raises(ValueError):
        LockState("", t0, t0)
    with pytest.raises(ValueError):
        LockState("usr_a", t0, t0, 0)
    st = LockState("usr_a", t0, t0)
    for decide in (decide_acquire, decide_renew, decide_takeover):
        with pytest.raises(ValueError):
            decide(st, "usr_a", naive)
    with pytest.raises(ValueError):
        is_expired(st, naive)


async def test_operations_store_what_they_decide():
    store = FakeLockStore()
    got = await acquire(store, KEY, "usr_a", t0)
    assert got == Acquire(LockState("usr_a", t0, t0, 1), None)
    assert await acquire(store, KEY, "usr_b", t0 + s(5)) == Refuse(holder="usr_a")
    assert await renew(store, KEY, "usr_b", t0 + s(5)) == NotHeld()
    renewed = await renew(store, KEY, "usr_a", t0 + s(30))
    assert renewed == Renew(LockState("usr_a", t0, t0 + s(30), 2), 1)
    taken = await take_over(store, KEY, "usr_admin", t0 + s(31))
    assert taken.state == LockState("usr_admin", t0 + s(31), t0 + s(31), 3)
    assert await store.load(KEY) == taken.state


class _AlwaysConflicts(FakeLockStore):
    def __init__(self) -> None:
        super().__init__()
        self.writes = 0

    async def store_if(self, key: str, expected_version: int | None, state: LockState) -> None:
        self.writes += 1
        raise LockConflict(key)


@pytest.mark.parametrize("operation", [acquire, take_over])
async def test_an_operation_that_keeps_losing_gives_up_with_a_conflict(operation):
    store = _AlwaysConflicts()
    with pytest.raises(LockConflict):
        await operation(store, KEY, "usr_a", t0)
    assert store.writes == MAX_ATTEMPTS


async def test_a_lost_round_is_decided_again_on_a_fresh_load():
    class _OtherWriterFirst(FakeLockStore):
        """Before this caller's first write lands, usr_b's acquire is stored."""

        raced = False

        async def store_if(self, key, expected_version, state):
            if not self.raced:
                self.raced = True
                await FakeLockStore.store_if(self, key, None, LockState("usr_b", t0, t0, 1))
            await super().store_if(key, expected_version, state)

    store = _OtherWriterFirst()
    assert await acquire(store, KEY, "usr_a", t0) == Refuse(holder="usr_b")
    assert (await store.load(KEY)).holder_user_id == "usr_b"


def test_a_renewal_never_moves_renewed_at_backwards():
    st = LockState("usr_a", t0, t0 + s(60), 2)
    assert decide_renew(st, "usr_a", t0 + s(30)) == Renew(LockState("usr_a", t0, t0 + s(60), 3), 2)
    own = decide_acquire(st, "usr_a", t0 + s(30))
    assert own == Acquire(LockState("usr_a", t0, t0 + s(60), 3), 2)


async def test_a_delayed_renewal_that_retries_keeps_the_later_renewal():
    """The renewal stamped t0+60 commits first; the one stamped t0+30 then loses the
    compare-and-set, reloads, and retries: ``renewed_at`` stays at t0+60."""

    class _LaterRenewalCommitsFirst(FakeLockStore):
        raced = False

        async def store_if(self, key, expected_version, state):
            if not self.raced:
                self.raced = True
                assert await renew(self, key, "usr_a", t0 + s(60)) == Renew(
                    LockState("usr_a", t0, t0 + s(60), 2), 1
                )
            await super().store_if(key, expected_version, state)

    store = _LaterRenewalCommitsFirst()
    await FakeLockStore.store_if(store, KEY, None, LockState("usr_a", t0, t0, 1))
    delayed = await renew(store, KEY, "usr_a", t0 + s(30))
    assert delayed == Renew(LockState("usr_a", t0, t0 + s(60), 3), 2)
    assert (await store.load(KEY)).renewed_at == t0 + s(60)
