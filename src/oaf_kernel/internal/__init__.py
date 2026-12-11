# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Internal service calls: the contract declaration, the HTTP adapter and the call identity."""

from importlib import import_module
from typing import TYPE_CHECKING

from oaf_kernel.internal.contract import (
    DEFAULT_MAX_BODY_BYTES,
    Operation,
    OperationSpec,
    contract,
    contract_id,
    declared_operations,
    operation,
    operation_path,
)

if TYPE_CHECKING:  # the heavy three, for type checkers only
    from oaf_kernel.internal.http import (
        AUTH_TIMEOUT,
        ContextResolverFn,
        ForwardedCall,
        current_connection,
        internal_client,
        internal_masking_filter,
        mount_internal,
    )
    from oaf_kernel.internal.idempotency import (
        IDEMPOTENCY_TABLE,
        INSTALLATION_TABLE,
        LOGIN_PRIVILEGES,
        TENANT_POLICY,
        GuardEntries,
        create_idempotency_tables,
        drop_idempotency_tables_sql,
        guard_entries,
        idempotency_key,
        idempotency_tables_sql,
    )
    from oaf_kernel.internal.identity import (
        ServiceLookupError,
        call_deadline,
        call_traceparent,
        current_idempotency_key,
        current_service,
    )

#: Which submodule each lazy name lives in. ``contract`` stays eager above: it imports neither
#: SQLAlchemy nor FastAPI, and it is the only part the ``contracts`` modules need. The other three
#: do, so importing this package used to pull the database and the HTTP server into every process
#: that only wanted a contract declaration -- including an engine box, which has no network at all
#: (oaf-kernel#35).
_LAZY = {
    "AUTH_TIMEOUT": "http",
    "ContextResolverFn": "http",
    "ForwardedCall": "http",
    "current_connection": "http",
    "internal_client": "http",
    "internal_masking_filter": "http",
    "mount_internal": "http",
    "IDEMPOTENCY_TABLE": "idempotency",
    "INSTALLATION_TABLE": "idempotency",
    "LOGIN_PRIVILEGES": "idempotency",
    "TENANT_POLICY": "idempotency",
    "GuardEntries": "idempotency",
    "create_idempotency_tables": "idempotency",
    "drop_idempotency_tables_sql": "idempotency",
    "guard_entries": "idempotency",
    "idempotency_key": "idempotency",
    "idempotency_tables_sql": "idempotency",
    "ServiceLookupError": "identity",
    "call_deadline": "identity",
    "call_traceparent": "identity",
    "current_idempotency_key": "identity",
    "current_service": "identity",
}


def __getattr__(name: str) -> object:
    """Import the submodule that owns ``name`` on first use (PEP 562)."""
    module = _LAZY.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(f"oaf_kernel.internal.{module}"), name)
    globals()[name] = value  # so the next lookup does not come back here
    return value


def __dir__() -> list[str]:
    return sorted(__all__)


__all__ = [
    "AUTH_TIMEOUT",
    "DEFAULT_MAX_BODY_BYTES",
    "IDEMPOTENCY_TABLE",
    "INSTALLATION_TABLE",
    "LOGIN_PRIVILEGES",
    "TENANT_POLICY",
    "ContextResolverFn",
    "ForwardedCall",
    "GuardEntries",
    "Operation",
    "OperationSpec",
    "ServiceLookupError",
    "call_deadline",
    "call_traceparent",
    "contract",
    "contract_id",
    "create_idempotency_tables",
    "current_connection",
    "current_idempotency_key",
    "current_service",
    "declared_operations",
    "drop_idempotency_tables_sql",
    "guard_entries",
    "idempotency_key",
    "idempotency_tables_sql",
    "internal_client",
    "internal_masking_filter",
    "mount_internal",
    "operation",
    "operation_path",
]
