# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Constants and builders shared by the database tests."""

import uuid

from pydantic import SecretStr

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.ids import from_uuid

KNOWN_HASH = "feedc0de" * 8
UNKNOWN_HASH = "0ddba11" * 8
TENANT_ID = from_uuid(uuid.UUID(int=1), "ten")
TENANT_B_ID = from_uuid(uuid.UUID(int=2), "ten")


def make_ctx(credential_hash: str) -> TenantContext:
    return TenantContext(
        tenant_id=TENANT_ID,
        actor=Actor(kind="user", id="usr_1"),
        credential="session",
        credential_hash=SecretStr(credential_hash),
        source="ui",
        request_id="req_1",
    )


# One known credential hash per kind, all belonging to tenant TENANT_ID. Every kind of
# ``CredentialKind`` has one, so an operation whose contract gives its kinds as "any" can be
# measured against each of them rather than against the four a test happened to need.
TOKEN_HASH_BY_KIND = {
    "session": "5e5510a1" * 8,
    "api_key": "a91ce700" * 8,
    "run": "00c0ffee" * 8,
    "job": "0b0b0b0b" * 8,
    "delegation": "de1e6a7e" * 8,
    "approval_link": "a9980e11" * 8,
    "file_link": "f11e11a1" * 8,
}
# Service token -> the service name the stub ``oaf.verify_service_token`` returns.
SERVICE_TOKENS = {
    "svc-token-orchestrator-0001": "orchestrator",
    "svc-token-runner-0001": "runner",
    "svc-token-auth-0001": "auth",
    "svc-token-worker-0001": "worker",
}
# A session of the other tenant: valid only when paired with TENANT_B_ID.
TENANT_B_HASH = "b0b5e551" * 8
