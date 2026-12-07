# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Internal service calls: the contract declaration, the HTTP adapter and the call identity."""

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
