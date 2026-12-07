# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Secret redaction, kept free of other kernel imports so errors and audit can both use it."""

import re
from typing import Any

from pydantic import SecretStr

SECRET_KEYS = {
    "password",
    "token",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "authorization",
    "credential",
    "credentials",
    "passphrase",
}
REDACTED = "[secret]"

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def is_secret_key(key: object) -> bool:
    """True when the normalised key, any ``_`` part, or any two adjacent parts is a secret name.

    ``client_secret``, ``accessToken`` and ``Password`` match; ``tokens_used`` does not.
    """
    if not isinstance(key, str):
        return False
    normal = _CAMEL.sub("_", key).lower().replace("-", "_")
    parts = [p for p in normal.split("_") if p]
    candidates = {normal, *parts}
    for a, b in zip(parts, parts[1:], strict=False):
        candidates.update((f"{a}_{b}", f"{a}{b}"))
    return not candidates.isdisjoint(SECRET_KEYS)


def _redact(value: Any) -> Any:
    if isinstance(value, SecretStr):
        return REDACTED
    if isinstance(value, dict):
        return {k: REDACTED if is_secret_key(k) else _redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_redact(v) for v in value)
    return value


def redact(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy with every ``SecretStr`` and every secret-named key's value replaced."""
    result: dict[str, Any] = _redact(data)
    return result
