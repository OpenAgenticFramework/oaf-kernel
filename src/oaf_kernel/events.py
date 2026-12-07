# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Domain events: ``<module>.<noun>.<past_verb>``, e.g. ``run.step.started``."""

from datetime import UTC, datetime
from typing import Any, Literal, Self

from pydantic import AwareDatetime, BaseModel, Field, field_validator, model_validator

from oaf_kernel.context import Actor

EVENT_TYPE_PATTERN = r"^[a-z_]+(\.[a-z_]+){2}$"


class Event(BaseModel):
    id: str
    scope: Literal["tenant", "installation"] = "tenant"
    tenant_id: str | None
    type: str = Field(pattern=EVENT_TYPE_PATTERN)
    time: AwareDatetime
    actor: Actor
    payload: dict[str, Any]
    schema_version: int = 1

    @field_validator("time")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def _scope_matches_tenant(self) -> Self:
        if (self.scope == "tenant") != (self.tenant_id is not None):
            raise ValueError("tenant_id is required for scope 'tenant' and must be None otherwise")
        return self
