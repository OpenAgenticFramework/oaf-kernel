# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Database access: scoped transactions, the migrate runner and the data-access lint."""

from oaf_kernel.db.engine import EngineNotSupported, create_engine
from oaf_kernel.db.scope import (
    NoTenantScopeViolation,
    ScopeSetupError,
    bind_credential,
    current_tenant_context,
    maintenance_transaction,
    no_tenant_transaction,
    scope_transaction,
    scoped_transaction,
)

__all__ = [
    "EngineNotSupported",
    "NoTenantScopeViolation",
    "ScopeSetupError",
    "bind_credential",
    "create_engine",
    "current_tenant_context",
    "maintenance_transaction",
    "no_tenant_transaction",
    "scope_transaction",
    "scoped_transaction",
]
