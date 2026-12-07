# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The expression language version (ADR 0003 point 7).

``LANGUAGE_VERSION`` is recorded with every published workflow version. It changes when a function
of the library changes or is removed, when the CEL implementation changes, and when that
implementation's version changes. ``tests/expressions/test_readable.py`` holds it to the pinned
implementation and to the function signatures, so a change to either without a bump fails.
"""

from __future__ import annotations

import hashlib

LANGUAGE_VERSION = "cel-1"

IMPLEMENTATION = "cel-expr-python"
IMPLEMENTATION_VERSION = "0.1.4"

# What ``LANGUAGE_VERSION`` was cut from: the implementation pin and the library's signatures.
# A new value here without a new ``LANGUAGE_VERSION`` is the mistake the test exists to catch.
LANGUAGE_FINGERPRINTS: dict[str, str] = {
    "cel-1": "88414afca4080f50",
}


def fingerprint(signatures: list[str]) -> str:
    """A short digest of the implementation pin and the function library's signatures."""
    text = "\n".join([f"{IMPLEMENTATION}=={IMPLEMENTATION_VERSION}", *sorted(signatures)])
    return hashlib.sha256(text.encode()).hexdigest()[:16]
