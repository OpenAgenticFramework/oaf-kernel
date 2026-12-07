# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Who is calling, for which tenant. Services read it via ``Depends(current_context)``."""

from typing import Literal, Protocol

from fastapi import Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from oaf_kernel.errors import ApiError

CredentialKind = Literal[
    "session", "api_key", "run", "delegation", "job", "approval_link", "file_link"
]
AuditSource = Literal["ui", "api_key", "mcp", "assistant", "publisher", "system", "file_link"]


class Actor(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: Literal["user", "api_key", "run", "publisher", "system", "assistant", "job"]
    id: str


class TenantContext(BaseModel):
    model_config = ConfigDict(frozen=True)

    tenant_id: str
    actor: Actor
    credential: CredentialKind
    # Request-scoped bearer value: never serialised, never in repr.
    credential_hash: SecretStr = Field(exclude=True, repr=False)
    source: AuditSource
    request_id: str


class ContextResolver(Protocol):
    """Turns a request into a context, or ``None`` when the caller is not authenticated."""

    async def resolve(self, request: Request) -> TenantContext | None: ...


class FakeContextResolver:
    """Test fake: returns whatever context it was given."""

    def __init__(self, context: TenantContext | None = None) -> None:
        self._context = context

    def set(self, context: TenantContext | None) -> None:
        self._context = context

    async def resolve(self, request: Request) -> TenantContext | None:
        return self._context


_resolver: ContextResolver | None = None


def set_context_resolver(resolver: ContextResolver) -> None:
    global _resolver
    _resolver = resolver


def reset_context_resolver() -> None:
    global _resolver
    _resolver = None


async def current_context(request: Request) -> TenantContext:
    """FastAPI dependency. 401 ``auth.unauthenticated`` when no resolver or no context."""
    context = await _resolver.resolve(request) if _resolver is not None else None
    if context is None:
        raise ApiError("auth.unauthenticated", status=401)
    return context
