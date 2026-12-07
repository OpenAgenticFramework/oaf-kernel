# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Audit entries. Secrets never reach the entry: ``before`` and ``after`` are redacted on build."""

from datetime import UTC, datetime
from typing import Any, Literal, Self

from pydantic import AwareDatetime, BaseModel, field_validator, model_validator

from oaf_kernel.context import Actor, AuditSource
from oaf_kernel.redaction import REDACTED, SECRET_KEYS, redact

__all__ = ["REDACTED", "SECRET_KEYS", "AuditEntry", "redact"]


class AuditEntry(BaseModel):
    scope: Literal["tenant", "installation"] = "tenant"
    tenant_id: str | None
    actor: Actor
    source: AuditSource
    action: str
    target_kind: str
    target_id: str
    before: dict[str, Any] | None
    after: dict[str, Any] | None
    at: AwareDatetime
    request_id: str

    @field_validator("before", "after")
    @classmethod
    def _redact_snapshot(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        return None if value is None else redact(value)

    @field_validator("at")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def _scope_matches_tenant(self) -> Self:
        if (self.scope == "tenant") != (self.tenant_id is not None):
            raise ValueError("tenant_id is required for scope 'tenant' and must be None otherwise")
        return self
