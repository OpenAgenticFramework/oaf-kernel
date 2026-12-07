# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeLockStore``: an in-memory ``oaf_kernel.editlock.LockStore`` with a real compare-and-set.

``load`` yields to the event loop after reading, so two concurrent operations both read before
either writes: the interleaving a database gives two requests, and the one that makes a store
without compare-and-set hand the lock to both. ``EditLockStoreSuite`` runs against it.
"""

import asyncio

from oaf_kernel.editlock import LockConflict, LockState

__all__ = ["FakeLockStore"]


class FakeLockStore:
    def __init__(self) -> None:
        self._rows: dict[str, LockState] = {}

    async def load(self, key: str) -> LockState | None:
        state = self._rows.get(key)
        await asyncio.sleep(0)
        return state

    async def store_if(self, key: str, expected_version: int | None, state: LockState) -> None:
        current = self._rows.get(key)
        if (None if current is None else current.version) != expected_version:
            raise LockConflict(key)
        self._rows[key] = state
