# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""In-memory fakes, one per module, following each contract's section 6.

A fake does not deduplicate mutating operations: calling one twice with the same idempotency key
runs it twice. Deduplication is a property of the HTTP adapter only (ADR 0020 amendment 7;
``oaf_kernel.internal.idempotency``), tested there and in each callee's real-database suite.

**A fake never builds its own credential: it mints one through M1.** Take ``FakeIdentity`` as a
constructor seam and call ``issue(kind, tenant, subject, lifetime)`` for every context the fake
hands to another module, and ``revoke_credential(ctx)`` to end it. ``FakeTriggers`` is the worked
example (``m11_triggers.py``: the ``Credentials`` protocol, ``_job_context``, ``_revoke``).

The reason is not tidiness. Wherever the platform **re-reads** a credential, a context nobody
issued has no row to find, so it is refused: ``FakeOrchestrator.start_triggered_run`` re-reads the
firing's bound job credential in the transaction that commits the run, exactly as M9 does. On
oaf-kernel#22 that refused 29 of M11's tests at once and the symptom pointed at authentication
rather than at the missing seam. ``FakeIdentity.credential_is_live`` now raises and names the seam
instead of answering ``False``, because a credential nobody minted is not a credential that is
dead -- and a probe that cannot tell those apart proves nothing about scope (oaf-kernel#137).
"""
