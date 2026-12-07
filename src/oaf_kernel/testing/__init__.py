# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Contract suites and the harness that runs them against every implementation."""

from oaf_kernel.testing.harness import (
    DEFERRED,
    REAL_ONLY,
    SUITES,
    ContractHarness,
    ContractSuite,
    conflicting_phases,
    defer,
    register_suite,
)
from oaf_kernel.testing.m07_engines import M07EngineHarness, M07EngineSuite
from oaf_kernel.testing.m09_orchestrator import (
    Claim,
    M09Harness,
    M09OrchestratorSuite,
    OutwardCall,
)

__all__ = [
    "DEFERRED",
    "REAL_ONLY",
    "SUITES",
    "Claim",
    "ContractHarness",
    "ContractSuite",
    "M07EngineHarness",
    "M07EngineSuite",
    "M09Harness",
    "M09OrchestratorSuite",
    "OutwardCall",
    "conflicting_phases",
    "defer",
    "register_suite",
]
