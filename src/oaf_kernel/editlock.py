# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The edit-lock rule shared by agents (M06, now) and workflows (M08, phase 4).

Source: glue M06 section 3 *Edit lock*, ``rulings.md`` *Phase 3 start* P3S-9 (README C81), design
6.14 and ADR 0008 point 3. The lease is **120 s** and the holder renews every **30 s**; a lock
whose lease has run out may be acquired by anyone; a tenant admin may take over at any time. A
closed tab frees the draft within two minutes, and a brief network drop does not lose the lock.

Two layers:

- **Decisions** (``decide_acquire``, ``decide_renew``, ``decide_takeover``, ``is_expired``) are
  pure functions of a loaded ``LockState`` and a clock reading. Each answer that changes the lock
  carries the new state **and the version it was decided against** (``expected_version``).
- **Operations** (``acquire``, ``renew``, ``take_over``) run load → decide → conditional store
  against a ``LockStore``. The store writes only if the stored version still equals
  ``expected_version`` and otherwise raises ``LockConflict``; the operation then loads again and
  decides again, so of two callers racing for a free or expired lock exactly one gets ``Acquire``
  and the other gets ``Refuse``. **Exclusivity is the store's compare-and-set, not the caller's
  discipline**: a service calls the operations, never a decision followed by an unconditional
  write. ``oaf_kernel.testing.editlock.EditLockStoreSuite`` holds a real store to this, including
  two concurrent acquires of which exactly one wins.

The caller checks roles (only an admin reaches ``take_over``) and maps ``Refuse`` to
``agent.locked`` (details: holder) and ``NotHeld`` to ``agent.lock_not_held``.

Two points the ruling does not spell out, decided here:

- **The lease ends at exactly** ``renewed_at + LOCK_LEASE``: at that instant the lock is expired.
- **A holder whose lease has run out no longer holds the lock.** ``decide_renew`` answers
  ``NotHeld`` for it, as the ruling's cost note expects ("a slow network loses a lock mid-edit and
  the next save gets ``agent.lock_not_held``"); the holder acquires again, which succeeds unless
  someone else already has.
- **A renewal never moves** ``renewed_at`` **backwards.** Two renewals by the same holder can commit
  out of order; the one that lost the compare-and-set retries with an older clock reading, so the
  holder's renewal (and re-acquire) stores ``max(current renewed_at, now)``.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

__all__ = [
    "LOCK_LEASE",
    "LOCK_RENEW_EVERY",
    "MAX_ATTEMPTS",
    "Acquire",
    "LockConflict",
    "LockState",
    "LockStore",
    "NotHeld",
    "Refuse",
    "Renew",
    "acquire",
    "decide_acquire",
    "decide_renew",
    "decide_takeover",
    "is_expired",
    "renew",
    "take_over",
]

LOCK_LEASE = timedelta(seconds=120)
LOCK_RENEW_EVERY = timedelta(seconds=30)
#: How many load → decide → store rounds an operation tries before giving up with
#: ``LockConflict``. Each lost round means another writer changed the lock in between, so the next
#: decision usually refuses rather than retrying; the cap stops a livelock, it is not a back-off.
MAX_ATTEMPTS = 3


def _aware(value: datetime, name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")
    return value


@dataclass(frozen=True, slots=True)
class LockState:
    """Who holds the edit lock, since when, when they last renewed it, and the row's version.

    ``version`` starts at 1 and grows by one on every stored change; it is the compare-and-set
    token ``LockStore.store_if`` checks.
    """

    holder_user_id: str
    acquired_at: datetime
    renewed_at: datetime
    version: int = 1

    def __post_init__(self) -> None:
        if not self.holder_user_id:
            raise ValueError("holder_user_id must not be empty")
        if self.version < 1:
            raise ValueError("version must be at least 1")
        _aware(self.acquired_at, "acquired_at")
        _aware(self.renewed_at, "renewed_at")


@dataclass(frozen=True, slots=True)
class Acquire:
    """The caller holds the lock once ``state`` is stored over ``expected_version`` (``None``: only
    if no lock is stored)."""

    state: LockState
    expected_version: int | None


@dataclass(frozen=True, slots=True)
class Refuse:
    """Someone else holds an unexpired lock."""

    holder: str


@dataclass(frozen=True, slots=True)
class Renew:
    """The holder's lease is extended once ``state`` is stored over ``expected_version``."""

    state: LockState
    expected_version: int


@dataclass(frozen=True, slots=True)
class NotHeld:
    """The caller does not hold a live lock."""


class LockConflict(Exception):
    """The stored lock is not at the version the decision was made against: someone else wrote it
    between this caller's load and its store. Raised by ``LockStore.store_if``; raised by an
    operation only after ``MAX_ATTEMPTS`` lost rounds."""


class LockStore(Protocol):
    """Where one service keeps its edit locks (M06: one row per agent; M08: per workflow).

    ``key`` names one lockable thing; a store bound to a tenant scopes it to that tenant.
    """

    async def load(self, key: str) -> LockState | None:
        """The stored lock, or ``None`` when there is none."""
        ...

    async def store_if(self, key: str, expected_version: int | None, state: LockState) -> None:
        """Store ``state`` only if the stored lock's version is ``expected_version`` (``None``: only
        if no lock is stored), atomically; otherwise raise ``LockConflict`` and change nothing."""
        ...


# ---------------------------------------------------------------- decisions


def _next(state: LockState | None) -> int:
    return 1 if state is None else state.version + 1


def _version(state: LockState | None) -> int | None:
    return None if state is None else state.version


def is_expired(state: LockState, now: datetime) -> bool:
    """Whether ``state``'s lease has run out at ``now``."""
    return _aware(now, "now") >= state.renewed_at + LOCK_LEASE


def decide_acquire(state: LockState | None, user_id: str, now: datetime) -> Acquire | Refuse:
    """Free, already the caller's, or expired: the caller acquires. Otherwise refused."""
    _aware(now, "now")
    if state is None or is_expired(state, now):
        return Acquire(LockState(user_id, now, now, _next(state)), _version(state))
    if state.holder_user_id == user_id:
        renewed = max(state.renewed_at, now)
        return Acquire(LockState(user_id, state.acquired_at, renewed, _next(state)), state.version)
    return Refuse(holder=state.holder_user_id)


def decide_renew(state: LockState | None, user_id: str, now: datetime) -> Renew | NotHeld:
    """The holder of a live lock renews it; anyone else, or an expired holder, does not hold it."""
    _aware(now, "now")
    if state is None or state.holder_user_id != user_id or is_expired(state, now):
        return NotHeld()
    renewed = max(state.renewed_at, now)
    return Renew(LockState(user_id, state.acquired_at, renewed, _next(state)), state.version)


def decide_takeover(state: LockState | None, admin_user_id: str, now: datetime) -> Acquire:
    """An admin takes the lock whoever holds it. The caller has already checked the role."""
    _aware(now, "now")
    return Acquire(LockState(admin_user_id, now, now, _next(state)), _version(state))


# ---------------------------------------------------------------- operations


async def acquire(store: LockStore, key: str, user_id: str, now: datetime) -> Acquire | Refuse:
    """Acquire ``key``'s lock for ``user_id``, stored with compare-and-set."""
    for _ in range(MAX_ATTEMPTS):
        decision = decide_acquire(await store.load(key), user_id, now)
        if isinstance(decision, Refuse):
            return decision
        try:
            await store.store_if(key, decision.expected_version, decision.state)
        except LockConflict:
            continue
        return decision
    raise LockConflict(key)


async def renew(store: LockStore, key: str, user_id: str, now: datetime) -> Renew | NotHeld:
    """Renew ``user_id``'s lock on ``key``, stored with compare-and-set."""
    for _ in range(MAX_ATTEMPTS):
        decision = decide_renew(await store.load(key), user_id, now)
        if isinstance(decision, NotHeld):
            return decision
        try:
            await store.store_if(key, decision.expected_version, decision.state)
        except LockConflict:
            continue
        return decision
    raise LockConflict(key)


async def take_over(store: LockStore, key: str, admin_user_id: str, now: datetime) -> Acquire:
    """An admin takes ``key``'s lock, stored with compare-and-set. The caller checked the role."""
    for _ in range(MAX_ATTEMPTS):
        decision = decide_takeover(await store.load(key), admin_user_id, now)
        try:
            await store.store_if(key, decision.expected_version, decision.state)
        except LockConflict:
            continue
        return decision
    raise LockConflict(key)
