# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every module contract declared for the internal listener (ADR 0020 point 2).

The expected metadata below is typed from the glue repository's contract tables, **not** read back
from the declaration: a table that takes its expected values from the Protocol it is checking agrees
with whatever that Protocol says. Each row is one operation of one contract document's section 2
*Callers / Credential kinds / Idempotency key / Errors* table:

- M01 ``list_members_with_role`` — ``M01-identity.md``, plus the 2026-10-29 amendment that added the
  ``job`` kind for the phase 1 plan.
- M01 ``authorize``, ``record_run_scope``, ``revoke_run_credential``, ``issue_broker_token``,
  ``bind_broker_token``, ``revoke_broker_tokens``, ``resolve_broker_token``, ``is_credential_live``
  — the same table, served for the thin slice (OpenAgenticFramework#246; S2's internal listener
  bullet, which adds ``oaf-runner`` to ``is_credential_live``).
- M03 ``credential_for_broker_provider`` — ``M03-vault.md``'s row (R22, R37), for the broker.
- M04 ``get_provider_route`` — ``M04-providers.md``'s row (R2, R22), for the broker and M9.
- M03 ``credential_for_broker`` — ``M03-vault.md``'s ``RunCredentials`` way 1, served for slice 2's
  connection routes (S10-3; oaf-api#308): caller ``oaf-runner``, kind ``run``.
- M03 ``injection_for_run`` (caller ``oaf-runner``) and ``revoke_minted_for_run`` (caller
  ``oaf-orchestrator``) — ``M03-vault.md``'s rows, kind ``run``, for the broker and M9's run end
  (oaf-runner#4). The codes beyond the row's two are those the in-process method raises.
- M04 ``record_usage`` — ``M04-providers.md``'s row (R2, P2-G24), for the broker's usage of record
  (oaf-runner#4); ``auth.forbidden`` for another run's ``run_id`` or ``call_id`` (oaf-api#395).
- M05 ``get_connection``, ``route_specs`` — ``M05-tools.md`` section 2's callers table, narrowed
  for slice 2 (oaf-kernel#124): callers ``oaf-runner`` and ``oaf-orchestrator``, kind ``run``.
- M03 ``create_tenant_key_for_signup``, ``read_installation_secret``, ``seal_installation_value``,
  ``open_installation_value`` — ``M03-vault.md``, plus rulings R4, R23, T11-T13.
- M13 ``record_audit``, ``record_installation_audit`` — ``M13-observability.md``, plus ruling R5.
- M13 ``email_delivery_configured``, ``send_email``, ``send_untenanted_email`` — the same
  document's 2026-11-02 amendment, which split one email row into three operations so that each
  could declare a single credential-kind rule (ADR 0020 points 2 and 4).
- M10 ``proxy_fetch`` — ``M10-runner.md`` section 2, *``proxy_fetch`` in phase 1* (ruled
  2026-11-02), widened by *Phase 2 amendments (2026-11-16)* (oaf-runner#4): caller ``triggers``
  under ``job`` for route kind ``watcher``. Its callee is ``oaf-runner``, so ``api`` is a remote
  caller there.
- M10 ``start_box``, ``stop_box`` — ``M10-runner.md`` section 2 *Boxes* ("Kinds: run. Callers:
  oaf-orchestrator") with section 5's codes; ``start_box`` also answers M3's three injection
  refusals unchanged (oaf-runner#54).
- M18 ``create_run_file``, ``get_file``, ``issue_download_link`` — ``M18-files.md`` section 2,
  *Internal operations* (amended 2026-11-18, oaf-kernel#181): callers ``runner`` and, for a step
  output list carried by reference (oaf-kernel#221), ``orchestrator``; kind ``run``, the caller's
  own run only. The two link operations return a secret (the link URL carries it).
- The runner's box-start operations (oaf-kernel#185): M03 ``mint_for_run`` and ``revoke_minted``,
  M05 ``package_mounts`` and ``get_trust_policy``, M18 ``get_installation_object_for_run`` —
  caller ``runner``, kind ``run`` (the trust policy none); and M10 ``oauth_exchange`` — caller
  ``api``, no credential (ruling R28). ``M03-vault.md``, ``M05-tools.md``, ``M18-files.md`` and
  ``M10-runner.md`` *Amendments (2026-11-19, oaf-kernel#185)*.
- M04 ``get_prices`` (oaf-kernel#187) — caller ``runner``, kind ``run``, the broker's spend limit;
  ``M04-providers.md`` *Amendments (2026-11-19, oaf-kernel#187)*.
- M05 ``mcp_server_route`` (oaf-kernel#192) — caller ``runner``, kind ``run``, a pinned MCP
  server's broker route; ``M05-tools.md`` and ``M03-vault.md`` *Amendments (2026-11-19,
  oaf-kernel#192)* (``credential_for_broker`` gains ``mcp_server_id``, its row unchanged).
- M03 ``use_secret`` and M05 ``get_watcher_connection`` (oaf-kernel#224) — caller ``triggers``,
  kind ``job``: a connector watcher's poll reads the connection its watcher names and that
  connection's secret, admitted by the credential's watcher-poll binding only.
- M18 ``store_file`` (oaf-kernel#213) — ``M18-files.md`` section 2 *Files* ("Kinds: ... job (M11's
  email-intake job, ruling R6). Callers: ... oaf-triggers"): caller ``triggers``, kind ``job``, a
  file of the bound firing's own email trigger; mutating, the attachment base64 under a 36 MiB cap.
- M09 ``OrchestratorInternalV1``, 32 operations (three step-work rows at phase 4) —
  ``M09-orchestrator.md`` section 2, *The internal-operation declaration* (ruled 2026-11-03),
  reused from ``tests/contract/test_m09_declarations.py``. Its callee is ``oaf-orchestrator``.

Caller names are the **bare** service identity of ADR 0020 point 3 (ruled 2026-10-31): the compose
service name, which is what ``oaf.service_identities.service`` holds. Contract prose saying
``oaf-auth`` means service ``auth``.
"""

import ast
import asyncio
import base64
import collections
import importlib.util
import json
import pathlib
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from decimal import Decimal
from types import UnionType
from typing import (
    Annotated,
    Any,
    Literal,
    NamedTuple,
    NewType,
    Protocol,
    TypeAliasType,
    Union,
    cast,
    get_args,
    get_origin,
    get_type_hints,
)

import httpx
import pytest
from pydantic import (
    AwareDatetime,
    Base64Bytes,
    BaseModel,
    Discriminator,
    Json,
    PlainSerializer,
    SecretBytes,
    SecretStr,
    Tag,
    ValidationError,
    WithJsonSchema,
)
from pydantic_core import to_jsonable_python

from oaf_kernel.audit import AuditEntry
from oaf_kernel.contracts.m01_identity import (
    APPROVAL_LINK_OPERATIONS,
    APPROVAL_LINK_READ_OPERATIONS,
    Authorized,
    AuthorizeRequest,
    BindBrokerToken,
    BrokerBinding,
    BrokerGrant,
    BrokerToken,
    BrokerTokenBound,
    BrokerTokensRevoked,
    CredentialLive,
    CredentialLiveQuery,
    IdentityInternalV1,
    IssueBrokerToken,
    Members,
    MembersWithRole,
    RecordRunScope,
    ResolveBrokerToken,
    RevokeBrokerTokens,
    RevokeRunCredential,
    RunCredentialRevoked,
    RunScopeRecorded,
    Target,
    TargetRef,
)
from oaf_kernel.contracts.m03_vault import (
    MAX_SEALED_WIRE_NUMBER,
    VERIFY_WEBHOOK_MAX_BODY_BYTES,
    WEBHOOK_MESSAGE_MAX_BYTES,
    BrokerCredential,
    BrokerProviderCredential,
    CreateWebhookSecret,
    DeleteWebhookSecret,
    InstallationScanVersion,
    InstallationScanVersionQuery,
    InstallationSecrets,
    MintedRevoked,
    MintForRun,
    OpenedInstallationValue,
    OpenInstallationValue,
    ReadInstallationSecret,
    ReplaceWebhookSecret,
    ReportSealedValues,
    RevokeMinted,
    RunMintedCredential,
    SealedInstallationValue,
    SealedValueCount,
    SealedValuesReported,
    SealInstallationValue,
    SignupTenantKey,
    SignupTenantKeyOutcome,
    UseSecret,
    VaultInternalV1,
    VerifyWebhookSignature,
    WebhookSignatureVerdict,
)
from oaf_kernel.contracts.m04_providers import (
    GetPrices,
    GetProviderRoute,
    GetRunSpend,
    PriceAnswer,
    ProviderRoute,
    ProvidersInternalV1,
    RunSpend,
)
from oaf_kernel.contracts.m05_tools import (
    CatalogueApprovalViewRequest,
    CatalogueImportView,
    ConnectionInfo,
    CurrentReleaseGenerationQuery,
    DescribedTools,
    DescribeToolsRequest,
    GetConnection,
    GetReleaseGeneration,
    McpServerRoute,
    McpServerRouteRequest,
    NeedsAttentionReported,
    PackageMounts,
    PackageMountsRequest,
    ReleaseGeneration,
    ReportNeedsAttention,
    RequestTokenRefresh,
    RouteSpecs,
    RouteSpecsRequest,
    TokenRefreshOutcome,
    ToolDescriptor,
    ToolRef,
    ToolsInternalV1,
    TrustPolicyQuery,
    TrustRoot,
)
from oaf_kernel.contracts.m06_agents import (
    AgentsInternalV1,
)
from oaf_kernel.contracts.m06_agents import (
    ApprovalViewRequest as AgentApprovalViewRequest,
)
from oaf_kernel.contracts.m08_workflows import (
    ApprovalViewRequest as WorkflowApprovalViewRequest,
)
from oaf_kernel.contracts.m08_workflows import (
    WorkflowsInternalV1,
)
from oaf_kernel.contracts.m09_orchestrator import (
    ANSWER_ACTION,
    ANSWER_OPERATIONS,
    PENDING_ACTION_READ_OPERATION,
    OrchestratorInternalV1,
)
from oaf_kernel.contracts.m09_orchestrator import (
    _TagRequiredInSchema as TagRequired,  # one arm's published schema; see the allowlist
)
from oaf_kernel.contracts.m10_runner import (
    Box,
    BoxSpec,
    BoxStopped,
    Limits,
    OAuthExchangeRequest,
    OutboundRequest,
    OutboundResponse,
    RunnerInternalV1,
    StopBoxRequest,
)
from oaf_kernel.contracts.m11_triggers import TriggersInternalV1
from oaf_kernel.contracts.m13_observability import (
    EmailDeliveryQuery,
    EmailDeliveryState,
    EmailTemplate,
    NotifyPendingActionRequest,
    ObservabilityInternalV1,
    RecordAudit,
    Recorded,
    RecordInstallationAudit,
    SendEmail,
    SendResult,
    SendUntenantedEmail,
    TelemetrySettingsQuery,
    TelemetrySettingsState,
    TenantedEmailTemplate,
    UntenantedEmailTemplate,
)
from oaf_kernel.contracts.m15_assistant import AssistantInternalV1
from oaf_kernel.contracts.m18_files import (
    CreateRunFile,
    FileMeta,
    FilesInternalV1,
    GetFile,
    GetInstallationObjectForRun,
    InstallationObjectChunk,
    IssueDownloadLink,
    Link,
    RunFileCreated,
    StoreIntakeFile,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import internal_client, mount_internal
from oaf_kernel.internal.contract import (
    DEFAULT_MAX_BODY_BYTES,
    ContractId,
    contract,
    contract_id,
    declared_operations,
    operation,
    operation_path,
)

# ---------------------------------------------------------------- what each contract declares

# ADR 0020 amendment 8: "a byte cap (default 1 MiB, settable per operation in the contract)". The
# literal is written out rather than imported: sharing ``DEFAULT_MAX_BODY_BYTES`` with the
# declaration would move both sides of the assertion together, so the test would agree with whatever
# the kernel's constant became. ``test_the_kernel_default_is_the_adr_s_number`` pins the constant to
# this number separately.
ADR_DEFAULT_MAX_BODY_BYTES = 1024 * 1024
DEFAULT = ADR_DEFAULT_MAX_BODY_BYTES

# operation -> callers, kinds, mutating, errors, returns_secret, max_body_bytes
Expected = dict[str, tuple[frozenset[str], frozenset[str] | None, bool, tuple[str, ...], bool, int]]

M01_EXPECTED: Expected = {
    "list_members_with_role": (
        # oaf-api is in-process; ``worker`` is declared on the contracts README clause that makes
        # this an internal call from phase 1 (the gap is flagged in the Protocol and on #62).
        frozenset({"orchestrator", "worker"}),
        frozenset({"session", "api_key", "run", "delegation", "job"}),
        False,
        (),
        False,
        DEFAULT,
    ),
    # The thin slice's eight (OpenAgenticFramework#246). oaf-api is in process on every row.
    "authorize": (
        frozenset({"orchestrator", "triggers", "runner"}),
        frozenset({"session", "api_key", "run", "delegation", "job", "approval_link", "file_link"}),
        False,
        ("auth.forbidden",),
        False,
        DEFAULT,
    ),
    "record_run_scope": (
        frozenset({"orchestrator"}),
        # The table gives three; ``delegation`` is added because ``startRun`` admits it and records
        # the scope under that credential (flagged in the Protocol as a gap in the contract text).
        # ``job``: a triggered start, under the webhook firing's bound credential (oaf-api#420).
        frozenset({"session", "api_key", "run", "delegation", "job"}),
        True,
        ("auth.run_scope_exists", "auth.forbidden"),
        False,
        DEFAULT,
    ),
    "revoke_run_credential": (
        frozenset({"orchestrator"}),
        frozenset({"run"}),
        True,
        (),
        False,
        DEFAULT,
    ),
    "issue_broker_token": (
        frozenset({"orchestrator", "runner"}),
        frozenset({"run"}),
        True,
        ("auth.forbidden",),
        True,  # the response is the token (ADR 0020 amendment 7 names this operation)
        DEFAULT,
    ),
    "bind_broker_token": (
        frozenset({"orchestrator", "runner"}),
        frozenset({"run"}),
        True,
        ("auth.forbidden", "auth.broker_token_already_bound"),
        False,
        DEFAULT,
    ),
    "revoke_broker_tokens": (
        frozenset({"orchestrator", "runner"}),
        frozenset({"run"}),
        True,
        ("auth.forbidden",),
        False,
        DEFAULT,
    ),
    "resolve_broker_token": (
        frozenset({"runner"}),
        None,
        False,
        (
            "auth.broker_token_invalid",
            "auth.broker_token_unbound",
            "tenant.suspended",
            "tenant.deleted",
        ),
        True,  # the grant carries the run credential's hash, which the broker forwards (R2)
        DEFAULT,
    ),
    "is_credential_live": (
        # The table names oaf-api (M12) and oaf-orchestrator; ``runner`` is S2's addition for the
        # broker, flagged in the Protocol as a gap in the contract text.
        frozenset({"orchestrator", "runner"}),
        frozenset({"session", "api_key", "run", "delegation"}),
        False,
        (),
        False,
        DEFAULT,
    ),
}

M03_EXPECTED: Expected = {
    "create_tenant_key_for_signup": (
        frozenset({"auth"}),
        None,
        True,
        (
            "vault.lifecycle_row_invalid",
            "vault.tenant_deleted",
            "vault.rotation_in_progress",
            "vault.unavailable",
        ),
        False,
        DEFAULT,
    ),
    "read_installation_secret": (
        frozenset({"auth"}),
        None,
        False,
        ("vault.secret_not_found", "vault.service_not_allowed", "vault.unavailable"),
        True,
        DEFAULT,
    ),
    "seal_installation_value": (
        frozenset({"auth"}),
        None,
        False,
        ("vault.sealed_value_invalid", "vault.service_not_allowed", "vault.unavailable"),
        True,
        DEFAULT,
    ),
    "open_installation_value": (
        frozenset({"auth"}),
        None,
        False,
        ("vault.sealed_value_invalid", "vault.service_not_allowed", "vault.unavailable"),
        True,
        DEFAULT,
    ),
    "installation_scan_version": (
        frozenset({"auth"}),
        None,
        False,
        ("vault.unavailable",),
        False,
        DEFAULT,
    ),
    "report_sealed_values": (
        frozenset({"auth"}),
        None,
        True,
        ("request.validation", "vault.unavailable"),
        False,
        DEFAULT,
    ),
    "credential_for_broker_provider": (
        frozenset({"runner"}),
        frozenset({"run"}),
        False,
        (
            "vault.provider_not_bound_to_run",
            "auth.forbidden",
            "vault.secret_not_found",
            "vault.unavailable",
        ),
        True,
        DEFAULT,
    ),
    "credential_for_broker": (
        frozenset({"runner"}),
        frozenset({"run"}),
        False,
        (
            "vault.not_bound_to_run",
            "auth.forbidden",
            "vault.secret_not_found",
            "vault.unavailable",
            "connection.not_assigned",
        ),
        True,
        DEFAULT,
    ),
    "injection_for_run": (
        frozenset({"runner"}),
        frozenset({"run"}),
        False,
        (
            "vault.not_injectable",
            "vault.no_injection_on_remote_runner",
            "vault.not_bound_to_run",
            "vault.secret_not_found",
            "vault.unavailable",
        ),
        True,
        DEFAULT,
    ),
    "revoke_minted_for_run": (
        frozenset({"orchestrator"}),
        frozenset({"run"}),
        True,
        ("auth.forbidden",),
        False,
        DEFAULT,
    ),
    # oaf-api#429: M11's signing secrets (R24). Create and replace carry the value in the request,
    # so they are returns_secret (sent unmasked, never deduplicated).
    "create_webhook_secret": (
        frozenset({"triggers"}),
        frozenset({"session", "api_key"}),
        True,
        (
            "vault.secret_name_taken",
            "vault.invalid_secret_value",
            "vault.tenant_key_pending",
            "vault.unavailable",
            "request.validation",
        ),
        True,
        DEFAULT,
    ),
    "replace_webhook_secret": (
        frozenset({"triggers"}),
        frozenset({"session", "api_key"}),
        True,
        (
            "vault.secret_not_found",
            "vault.invalid_secret_value",
            "vault.tenant_key_pending",
            "vault.unavailable",
        ),
        True,
        DEFAULT,
    ),
    "delete_webhook_secret": (
        frozenset({"triggers"}),
        frozenset({"session", "api_key"}),
        True,
        ("vault.secret_not_found", "vault.unavailable"),
        False,
        DEFAULT,
    ),
    "verify_webhook_signature": (
        frozenset({"triggers"}),
        None,
        False,
        ("vault.unavailable",),
        False,
        VERIFY_WEBHOOK_MAX_BODY_BYTES,
    ),
    # oaf-kernel#185: the runner's box start, under the claim's run credential. The mint returns the
    # token, so it is returns_secret and not mutating (``proxy_fetch``'s reason); the revoke is an
    # ordinary deduplicated write.
    "mint_for_run": (
        frozenset({"runner"}),
        frozenset({"run"}),
        False,
        (
            "vault.not_bound_to_run",
            "vault.mint_not_supported",
            "vault.connection_needs_attention",
            "vault.secret_not_found",
            "vault.unavailable",
        ),
        True,
        DEFAULT,
    ),
    "revoke_minted": (
        frozenset({"runner"}),
        frozenset({"run"}),
        True,
        ("auth.forbidden",),
        False,
        DEFAULT,
    ),
    # oaf-kernel#224: a connector watcher's poll, under its job credential bound to the watcher,
    # reads the secret of the connection the watcher names. Returns the value: never deduplicated.
    "use_secret": (
        frozenset({"triggers"}),
        frozenset({"job"}),
        False,
        ("auth.forbidden", "vault.secret_not_found", "vault.unavailable"),
        True,
        DEFAULT,
    ),
}

M05_EXPECTED: Expected = {
    "get_connection": (
        frozenset({"runner", "orchestrator"}),
        frozenset({"run"}),
        False,
        ("connection.not_found", "auth.forbidden", "connection.not_assigned"),
        False,
        DEFAULT,
    ),
    "route_specs": (
        frozenset({"runner", "orchestrator"}),
        frozenset({"run"}),
        False,
        ("connection.not_found", "auth.forbidden", "connection.not_assigned"),
        False,
        DEFAULT,
    ),
    # oaf-kernel#185: the runner's package mounts (the run's own pins) and the trust root (none).
    "package_mounts": (
        frozenset({"runner"}),
        frozenset({"run"}),
        False,
        ("package.not_found",),
        False,
        DEFAULT,
    ),
    "get_trust_policy": (frozenset({"runner"}), None, False, (), False, DEFAULT),
    # oaf-kernel#192: the broker's route to a pinned MCP server, under the run's credential.
    "mcp_server_route": (
        frozenset({"runner"}),
        frozenset({"run"}),
        False,
        ("mcp_server.not_found", "connection.not_assigned"),
        False,
        DEFAULT,
    ),
    # oaf-kernel#224: the same poll reads that connection's metadata and M3 handle. Its own row:
    # on ``get_connection`` the declaration would admit runner under job and triggers under run.
    "get_watcher_connection": (
        frozenset({"triggers"}),
        frozenset({"job"}),
        False,
        ("auth.forbidden", "connection.not_found"),
        False,
        DEFAULT,
    ),
    # oaf-engines#30: M9's approval gate reads a pinned tool's descriptor, under the run's own
    # credential. Without it every tool was unknown to the gate and every write/act call waited.
    "describe_tool": (
        frozenset({"orchestrator"}),
        frozenset({"run"}),
        False,
        ("tool.not_found", "tool.version_not_found"),
        False,
        DEFAULT,
    ),
    # The same read for a run's whole pin set in one call; each ref's refusal is answered in
    # its own entry with describe_tool's own codes.
    "describe_tools": (
        frozenset({"orchestrator"}),
        frozenset({"run"}),
        False,
        ("tool.not_found", "tool.version_not_found"),
        False,
        DEFAULT,
    ),
    # OpenAgenticFramework#598 (M09 item 1): M9's createPendingAction of an assistant's
    # catalogue import, under the creating run's credential. A read; no secret.
    "catalogue_approval_view": (
        frozenset({"orchestrator"}),
        frozenset({"run"}),
        False,
        ("api_catalogue.not_found", "pending_action.changed_since_approval", "auth.forbidden"),
        False,
        DEFAULT,
    ),
    # oaf-runner#5: the broker after a 401 on an oauth connection route, under the run's own
    # credential. Both mutate (idempotency key), neither returns a secret: never a token.
    "report_connection_needs_attention": (
        frozenset({"runner"}),
        frozenset({"run"}),
        True,
        ("connection.not_found",),
        False,
        DEFAULT,
    ),
    "request_token_refresh": (
        frozenset({"runner"}),
        frozenset({"run"}),
        True,
        ("connection.not_found", "connection.not_oauth"),
        False,
        DEFAULT,
    ),
    # OpenAgenticFramework#33 and #34: the run's own generation, and the current one.
    "get_release_generation": (
        frozenset({"runner", "orchestrator"}),
        frozenset({"run"}),
        False,
        ("platform.internal",),
        False,
        DEFAULT,
    ),
    "current_release_generation": (
        frozenset({"orchestrator"}),
        frozenset({"run", "session", "api_key", "delegation", "job"}),
        False,
        ("release.no_current_generation",),
        False,
        DEFAULT,
    ),
}

M04_EXPECTED: Expected = {
    "get_provider_route": (
        frozenset({"runner", "orchestrator"}),
        frozenset({"run"}),
        False,
        ("provider.not_found",),
        False,
        DEFAULT,
    ),
    # oaf-kernel#170: section 2's callers (the broker, and M9 for the run view and an awaited
    # child's spend cap) and kinds.
    "get_run_spend": (
        frozenset({"runner", "orchestrator"}),
        frozenset({"run", "session", "api_key", "delegation"}),
        False,
        ("usage.run_not_found",),
        False,
        DEFAULT,
    ),
    # oaf-kernel#187: the broker reserves a call's maximum cost (oaf-runner#73, oaf-runner#74).
    "get_prices": (
        frozenset({"runner"}),
        frozenset({"run"}),
        False,
        ("provider.not_found",),
        False,
        DEFAULT,
    ),
    "record_usage": (
        frozenset({"runner"}),
        frozenset({"run"}),
        True,
        ("provider.not_found", "auth.credential_kind_not_accepted", "auth.forbidden"),
        False,
        DEFAULT,
    ),
}

M13_EXPECTED: Expected = {
    "record_audit": (
        frozenset({"auth", "orchestrator", "runner", "triggers"}),
        frozenset({"session", "api_key", "run", "delegation", "job", "approval_link"}),
        True,
        ("audit.tenant_mismatch", "audit.context_mismatch", "audit.scope_mismatch"),
        False,
        DEFAULT,
    ),
    "record_installation_audit": (
        frozenset({"auth", "runner", "triggers"}),
        None,
        True,
        ("audit.scope_mismatch",),
        False,
        DEFAULT,
    ),
    # The three email operations of the 2026-11-02 amendment. ``oaf-api`` (M1, M2) is a caller of
    # the first two in the contract's table and is left out here for the reason the Protocol gives:
    # M13's platform side runs in the API process, so those calls never cross the listener.
    "email_delivery_configured": (
        frozenset({"auth", "orchestrator"}),
        None,
        False,
        (),
        False,
        DEFAULT,
    ),
    "send_email": (
        frozenset({"orchestrator", "worker"}),
        # "any": every kind the platform has. Written out rather than derived from
        # ``CredentialKind`` so that a kind added later fails here and somebody decides whether
        # "any" was meant to include it.
        frozenset({"session", "api_key", "run", "delegation", "job", "approval_link", "file_link"}),
        True,
        ("notify.unknown_template",),
        False,
        DEFAULT,
    ),
    "send_untenanted_email": (
        frozenset({"auth"}),
        None,
        True,
        ("notify.unknown_template",),
        False,
        DEFAULT,
    ),
    # Amended 2026-11-17 (oaf-kernel#152): "every service at start", over the listener for the
    # three that are not the API process. ``api`` and ``auth`` read the row in process.
    "telemetry_settings": (
        frozenset({"orchestrator", "runner", "triggers"}),
        None,
        False,
        (),
        False,
        DEFAULT,
    ),
    # Amended 2026-11-19 (oaf-kernel#231): the orchestrator, under the run that owns the action
    # only; any other run is auth.forbidden.
    "notify_pending_action": (
        frozenset({"orchestrator"}),
        frozenset({"run"}),
        True,
        ("auth.forbidden",),
        False,
        DEFAULT,
    ),
}

M10_EXPECTED: Expected = {
    "proxy_fetch": (
        frozenset({"api", "triggers"}),
        # run: M13's chat_delivery, under the run that owns the pending action (oaf-kernel#231).
        frozenset({"session", "api_key", "job", "run"}),
        False,
        ("egress.unreachable",),
        True,
        512 * 1024,
    ),
    "start_box": (
        frozenset({"orchestrator"}),
        frozenset({"run"}),
        True,
        (
            "box.start_failed",
            "box.image_not_allowed",
            "box.limit_above_maximum",
            "box.stale_fencing",
            "box.injection_refused_remote",
            "box.package_unavailable",
            "vault.not_injectable",
            "vault.not_bound_to_run",
            "vault.no_injection_on_remote_runner",
        ),
        True,  # ``BoxSpec.run_token`` is the run credential's value, which the box is given
        2 * 1024 * 1024,  # ``engine_spec`` carries the run's input, itself up to 1 MiB
    ),
    "stop_box": (
        frozenset({"orchestrator"}),
        frozenset({"run"}),
        True,
        ("box.not_found",),
        False,
        DEFAULT,
    ),
    # oaf-kernel#175: pausing a long-lived run saves its workspace to M18 first.
    "snapshot_workspace": (
        frozenset({"orchestrator"}),
        frozenset({"run"}),
        True,
        ("box.not_found", "box.stale_fencing", "box.snapshot_failed"),
        False,
        DEFAULT,
    ),
    # oaf-runner#94: a long-lived run's next input restarts the broker's step count, from M9 only.
    "begin_input": (
        frozenset({"orchestrator"}),
        frozenset({"run"}),
        True,
        ("box.not_found", "box.stale_fencing"),
        False,
        DEFAULT,
    ),
    # oaf-kernel#185 (ruling R28): M05's OAuth code exchange, from api only, with no credential.
    "oauth_exchange": (
        frozenset({"api"}),
        None,
        False,
        ("egress.unreachable",),
        True,
        128 * 1024,
    ),
}


def _load_m09_declarations() -> Any:
    """``tests/contract/test_m09_declarations.py``, loaded by path.

    That file types M09's 32-row declaration table from ``M09-orchestrator.md`` section 2; it is
    the same kind of table as the ones above, typed from the contract rather than read back from
    the declaration, so it is reused instead of typed out a second time where the two could drift.
    Loaded by path because ``tests/`` is not a package: an ordinary import would work only when
    pytest happened to have collected ``tests/contract`` first.
    """
    path = pathlib.Path(__file__).parents[1] / "contract" / "test_m09_declarations.py"
    spec = importlib.util.spec_from_file_location("_m09_declaration_table", path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_M09 = _load_m09_declarations()

# M09 ``OrchestratorInternalV1`` — ``M09-orchestrator.md`` section 2, *The internal-operation
# declaration* (ruled 2026-11-03). Every row also declares ``auth.forbidden``, last; no row returns
# a secret or states a body cap of its own.
M09_EXPECTED: Expected = {
    name: (callers, kinds, mutating, (*errors, "auth.forbidden"), False, DEFAULT)
    for name, (callers, kinds, mutating, errors) in _M09.TABLE.items()
}

# M18 ``FilesInternalV1`` (oaf-kernel#181): the runner's snapshot store and restore, under the run's
# own credential, and the same three for the orchestrator's item lists (oaf-kernel#221). The link
# operations are ``returns_secret`` because a link URL carries its secret,
# and not mutating for ``proxy_fetch``'s reason: never deduplicated, so a key would buy nothing.
M18_EXPECTED: Expected = {
    "create_run_file": (
        frozenset({"runner", "orchestrator"}),
        frozenset({"run"}),
        False,
        ("file.owner_not_found", "file.too_large"),
        True,
        DEFAULT,
    ),
    "get_file": (
        frozenset({"runner", "orchestrator"}),
        frozenset({"run"}),
        False,
        ("file.not_found",),
        False,
        DEFAULT,
    ),
    "issue_download_link": (
        frozenset({"runner", "orchestrator"}),
        frozenset({"run"}),
        False,
        ("file.not_found", "file.not_uploaded"),
        True,
        DEFAULT,
    ),
    # oaf-kernel#185: one chunk of an object of a package the caller's run pins.
    "get_installation_object_for_run": (
        frozenset({"runner"}),
        frozenset({"run"}),
        False,
        (
            "installation_object.not_found",
            "installation_object.not_pinned",
            "file.integrity_failed",
        ),
        False,
        DEFAULT,
    ),
    # oaf-kernel#213: the email-intake job's attachment, a file of its own firing's trigger. An
    # ordinary deduplicated write: a retry answers the first file, which is metadata, not a secret.
    "store_file": (
        frozenset({"triggers"}),
        frozenset({"job"}),
        True,
        ("file.too_large", "file.storage_unavailable", "auth.forbidden"),
        False,
        36 * 1024 * 1024,
    ),
    # oaf-box#16, oaf-orchestrator#40: M9's start of a run hands the files of its input to it, under
    # the credential of whoever starts it, a person or the parent run.
    "grant_run_files": (
        frozenset({"orchestrator"}),
        frozenset({"session", "api_key", "run"}),
        False,
        ("file.not_found", "file.not_uploaded"),
        False,
        1024 * 1024,
    ),
}

# M15 section 2 (amended 2026-11-20, glue#377): M9's read of an assistant run's definition at
# every claim, under that run's own credential. ``provider_ref`` names a provider and a model,
# never a key.
M15_EXPECTED: Expected = {
    "get_assistant_definition": (
        frozenset({"orchestrator"}),
        frozenset({"run"}),
        False,
        # platform.unavailable: no stored oaf/assistant copy to pin (oaf-orchestrator#6).
        ("assistant.not_assistant_run", "auth.forbidden", "platform.unavailable"),
        False,
        DEFAULT,
    ),
}

# M11 section 2 (oaf-triggers#30): M6's call on publish and stop, served by ``oaf-triggers``.
M11_EXPECTED: Expected = {
    "set_triggers_enabled_for": (
        frozenset({"api"}),
        frozenset({"session", "api_key", "delegation", "run"}),
        True,
        # oaf-kernel#216: a workflow's publish builds its trigger nodes' triggers here.
        (
            "trigger.target_not_published",
            "trigger.kind_not_available",
            "trigger.schedule_invalid",
            "trigger.time_zone_invalid",
            "request.validation",
            "auth.forbidden",
        ),
        False,
        DEFAULT,
    ),
    # OpenAgenticFramework#612: a trigger's sample for M08's test run; ``run`` is the assistant's
    # on-behalf-of test run. Not mutating: nothing is fired, started or marked seen.
    "sample_watcher": (
        frozenset({"api"}),
        frozenset({"session", "api_key", "run"}),
        False,
        (
            "trigger.sample_failed",
            "trigger.sample_empty",
            "trigger.sample_unavailable",
            "request.validation",
            "auth.forbidden",
        ),
        False,
        DEFAULT,
    ),
}

CONTRACTS: tuple[tuple[str, type, Expected], ...] = (
    ("m01", IdentityInternalV1, M01_EXPECTED),
    ("m03", VaultInternalV1, M03_EXPECTED),
    ("m04", ProvidersInternalV1, M04_EXPECTED),
    ("m05", ToolsInternalV1, M05_EXPECTED),
    ("m13", ObservabilityInternalV1, M13_EXPECTED),
    ("m18", FilesInternalV1, M18_EXPECTED),
    ("m15", AssistantInternalV1, M15_EXPECTED),
    ("m10", RunnerInternalV1, M10_EXPECTED),
    ("m09", OrchestratorInternalV1, M09_EXPECTED),
    ("m11", TriggersInternalV1, M11_EXPECTED),
)

ALL_EXPECTED: Expected = {
    name: row for _, _, expected in CONTRACTS for name, row in expected.items()
}
# The contracts whose callee is ``oaf-api`` itself; ``api`` calls them in process, never over HTTP.
SERVED_BY_API = frozenset(
    {
        IdentityInternalV1,
        VaultInternalV1,
        ProvidersInternalV1,
        ToolsInternalV1,
        ObservabilityInternalV1,
        FilesInternalV1,
        AssistantInternalV1,
    }
)
# The contracts served by another process (M10 by ``oaf-runner``, M09 by ``oaf-orchestrator``),
# where ``api`` is a remote caller like any other service.
SERVED_ELSEWHERE = frozenset({RunnerInternalV1, OrchestratorInternalV1, TriggersInternalV1})
# Operation names are the key of ``ALL_EXPECTED``: two contracts declaring one name would collapse
# into one row, and the second contract's metadata would be checked against the first's.
assert len(ALL_EXPECTED) == sum(len(expected) for _, _, expected in CONTRACTS)

# Every operation of every contract, as (protocol, name), for a per-operation parametrize.
EVERY_OPERATION = [(protocol, name) for _, protocol, exp in CONTRACTS for name in exp]


def _ops(protocol: type) -> dict[str, Any]:
    return {op.name: op for op in declared_operations(protocol)}


def _is_named_tuple(annotation: Any) -> bool:
    return (
        isinstance(annotation, type)
        and issubclass(annotation, tuple)
        and hasattr(annotation, "_fields")
    )


# The pydantic metadata a wire model may carry, and nothing else. A ``Tag`` and a
# ``Discriminator`` say which arm of a union a value is; a ``WithJsonSchema`` and the kernel's own
# ``_TagRequiredInSchema`` say how one arm is published. None of the four changes the value that
# travels, so every rule below is the element type's -- and
# ``test_the_published_schema_accepts_every_shape_exactly_once`` in
# ``tests/contract/test_m09_step_work_types.py`` is what holds the two schema forms honest about
# the shape they document. ``StepAssignment.resolved_settings`` is the first field to carry any of
# them: a tagged union, so an ``ItemsRef`` survives a JSON round trip as one (oaf-kernel#198).
#
# **Why an allowlist and not "strip whatever is there".** Other metadata does change the wire, and
# the field-form rule is the bound that makes these walkers sufficient, so it has to keep failing
# closed. Two measured on pydantic 2.14: ``Json[T]`` sends a JSON **string**, not a ``T``; and
# ``Annotated[SecretStr, PlainSerializer(...)]`` dumps the secret in clear, which is the premise of
# every secret rule in this file. Both survive in ``FieldInfo.annotation`` when nested inside a
# union arm or a ``| None``, which is exactly where a future author would put one.
ALLOWED_FIELD_METADATA: tuple[type, ...] = (Tag, Discriminator, WithJsonSchema, TagRequired)


def _without_metadata(annotation: Any) -> Any:
    """``Annotated[T, ...]`` read as ``T``, for every walker below, when the metadata is allowed.

    Each walker ends in a generic ``get_args`` recursion that would reach ``T`` anyway, and would
    also hand the walker a metadata object to answer about; stripping it once keeps that out of all
    four. An annotation carrying any other metadata is returned **unchanged**, which leaves the
    three detectors reading it exactly as they did before and leaves the field-form rule refusing
    it, because that rule admits an enumerated set of forms and ``Annotated`` is not one of them.
    """
    if get_origin(annotation) is not Annotated:
        return annotation
    element, *metadata = get_args(annotation)
    if all(isinstance(item, ALLOWED_FIELD_METADATA) for item in metadata):
        return element
    return annotation


def _annotation_holds(annotation: Any, target: type, seen: frozenset[type] = frozenset()) -> bool:
    """Whether a value of ``target`` can be held anywhere in an annotation, nested models included.

    Comparing a field's annotation to a type directly misses ``T | None``, ``list[T]``,
    ``dict[str, T]``, a ``NewType`` over ``T`` and a nested model holding one. Both detectors below
    use this: the same shallow comparison was wrong twice, once per detector, so it is written once.

    ``type[T]`` is deliberately **not** a match: that field holds the class, not an instance of it,
    so neither the audit rule nor the secret rule applies to it. Nor is ``Any``: see
    ``_field_form_is_allowed`` for why a field typed ``Any`` holds no declared type.

    The forms it does not understand cannot reach a wire model, because
    ``test_a_wire_model_uses_only_the_declared_field_forms`` refuses any annotation outside the set
    enumerated there. That is the bound that makes this walker sufficient rather than merely
    thorough: the input is constrained, so the reader does not have to anticipate every form.
    """
    annotation = _without_metadata(annotation)
    if isinstance(annotation, type) and issubclass(annotation, target):
        return True
    if isinstance(annotation, TypeAliasType):
        if annotation in seen:  # a self-referencing alias must not recurse for ever
            return False
        return _annotation_holds(annotation.__value__, target, seen | {annotation})
    if (supertype := getattr(annotation, "__supertype__", None)) is not None:
        return _annotation_holds(supertype, target, seen)  # NewType("X", T)
    if get_origin(annotation) is type:
        return False  # type[T] holds the class, not a T
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        if annotation in seen:  # a self-referencing model must not recurse for ever
            return False
        return any(
            _annotation_holds(info.annotation, target, seen | {annotation})
            for info in annotation.model_fields.values()
        )
    if _is_named_tuple(annotation):  # M09's event position: its fields are what it holds
        return any(
            _annotation_holds(field, target, seen) for field in get_type_hints(annotation).values()
        )
    return any(_annotation_holds(arg, target, seen) for arg in get_args(annotation))


def _carries_audit_entry(model: type[BaseModel]) -> bool:
    return any(
        _annotation_holds(info.annotation, AuditEntry) for info in model.model_fields.values()
    )


# ---------------------------------------------------------------- the declaration exists


@pytest.mark.parametrize(("module", "protocol", "expected"), CONTRACTS)
def test_the_module_declares_its_contract_id(
    module: str, protocol: type, expected: Expected
) -> None:
    """``contract_id`` returns for a real module Protocol, not only for a test double."""
    assert contract_id(protocol) == ContractId(module, 1)


def test_contract_id_raises_when_the_decorator_is_absent() -> None:
    """The negative control for the test above.

    A declaration mechanism whose absence is not detectable is the state issue #62 exists to leave:
    without this, a Protocol that merely looks declared would pass every other test in this file.
    """

    class NotDeclared(Protocol):
        @operation(callers=frozenset({"auth"}), kinds=None, mutating=False, errors=())
        async def read(self, request: RecordAudit) -> Recorded: ...

    with pytest.raises(TypeError) as raised:
        contract_id(NotDeclared)
    assert str(raised.value) == "NotDeclared is not declared with @contract(module=, major=)"


def test_the_contract_id_is_not_inherited_from_a_declared_base() -> None:
    """``contract_id`` reads the class's own ``__dict__``, so extending a declared contract does not
    silently make the subclass the same contract: two Protocols answering on one path would be
    ambiguous on the listener."""

    class Extends(VaultInternalV1, Protocol): ...

    with pytest.raises(TypeError):
        contract_id(Extends)


# ---------------------------------------------------------------- the metadata, per operation


@pytest.mark.parametrize(("module", "protocol", "expected"), CONTRACTS)
def test_every_declared_operation_is_stated_in_this_test(
    module: str, protocol: type, expected: Expected
) -> None:
    """Exhaustive both ways: a new operation fails here until somebody states its metadata, and a
    row left behind for an operation that no longer exists fails too."""
    assert set(_ops(protocol)) == set(expected)


@pytest.mark.parametrize(("protocol", "name"), EVERY_OPERATION)
def test_operation_metadata_is_stated_not_defaulted(protocol: type, name: str) -> None:
    """Every field of the contract table, asserted per operation and separately.

    A default nobody chose is how a secret-returning operation ends up marked as not returning one,
    so ``returns_secret`` and ``max_body_bytes`` are asserted as explicitly as the caller set. No
    contract states a per-operation body cap, so each operation states ADR 0020 amendment 8's
    default rather than leaving the field off.
    """
    callers, kinds, mutating, errors, returns_secret, max_body = ALL_EXPECTED[name]
    spec = _ops(protocol)[name].spec

    assert spec.callers == callers, f"{name}: caller set"
    assert spec.kinds == kinds, f"{name}: credential kinds"
    assert spec.mutating is mutating, f"{name}: mutating"
    assert spec.errors == errors, f"{name}: declared error codes, in the contract's order"
    assert spec.returns_secret is returns_secret, f"{name}: returns_secret"
    assert spec.max_body_bytes == max_body, f"{name}: max_body_bytes"


@pytest.mark.parametrize(("protocol", "name"), EVERY_OPERATION)
def test_an_audit_entry_obliges_the_operation_to_refuse_a_tenant_mismatch(
    protocol: type, name: str
) -> None:
    """``AuditEntry`` carries a caller-supplied ``tenant_id``, and it cannot be dropped: it is the
    contract's own model, built the same way in process and over the listener, and
    ``audit.tenant_mismatch`` exists because it travels.

    What the declaration can do is tie the field to the obligation: an operation whose request
    carries an ``AuditEntry`` under a credential must **declare** that code. That is a declaration
    requirement and nothing more — a callee that declares the code and then accepts a mismatch
    passes this test. Proving the refusal happens is a behavioural test against a real
    implementation, which lives in the dependent's own suite (oaf-api#148), because the kernel holds
    no implementation to refuse anything. The tenant itself is still never selected by the caller:
    the callee derives it from the forwarded credential (ADR 0020 point 4).

    The rule applies where there **is** a derived tenant to compare against, which is an operation
    declaring credential kinds. ``record_installation_audit`` declares none: it is installation
    scope, the adapter forwards no credential, so no tenant is derived and a mismatch code would
    have nothing to compare — and the contract lists no errors for it. What an installation entry
    naming a tenant should do is unspecified by the contract and is raised as a follow-up rather
    than answered with an error code invented here.

    Parametrized over every operation, so the rule is checked against each rather than only against
    the one it binds today; ``test_the_audit_entry_rule_has_something_to_check`` is the control that
    it is not vacuous everywhere.
    """
    op = _ops(protocol)[name]
    if not (_carries_audit_entry(op.request_model) and op.spec.kinds is not None):
        return
    assert "audit.tenant_mismatch" in op.spec.errors, (
        f"{name} carries an AuditEntry under a credential but does not declare "
        "audit.tenant_mismatch"
    )


def test_the_audit_entry_rule_has_something_to_check() -> None:
    """The control for the test above: a rule that applies to nothing passes for free.

    Both M13 audit operations carry an entry; exactly one of them takes a credential, and that one
    is what the rule binds. Asserting both lists keeps the distinction visible, so an operation that
    later gains or loses credential kinds fails here rather than quietly leaving the rule empty.
    """
    carrying = sorted(
        name
        for _, protocol, _expected in CONTRACTS
        for name, op in _ops(protocol).items()
        if _carries_audit_entry(op.request_model)
    )
    bound = sorted(
        name
        for _, protocol, _expected in CONTRACTS
        for name, op in _ops(protocol).items()
        if _carries_audit_entry(op.request_model) and op.spec.kinds is not None
    )
    assert carrying == ["record_audit", "record_installation_audit"]
    assert bound == ["record_audit"]


@pytest.mark.parametrize(("protocol", "name"), EVERY_OPERATION)
def test_no_caller_is_the_in_process_api(protocol: type, name: str) -> None:
    """The contracts mark ``oaf-api``'s own calls in-process, so the allow-list of a contract
    ``oaf-api`` serves must not admit service ``api``: that would grant over HTTP what the contract
    grants in process.

    **Stated exception: a contract served by another process.** There ``api`` is a remote caller,
    and whether it calls a given operation is that operation's row in the contract table, which
    ``test_operation_metadata_is_stated_not_defaulted`` asserts exactly. An earlier form of this
    rule required ``api`` on every operation of such a contract; that held for M10's one operation
    and is false for M09, whose ``list_inputs``, ``append_events`` and the ledger rows are called by
    ``orchestrator``, ``report_box_state`` by ``runner`` and the triggered starts by ``triggers``.
    The rule here is the in-process one, and it applies to every contract ``oaf-api`` serves.
    """
    if protocol in SERVED_BY_API:
        assert "api" not in _ops(protocol)[name].spec.callers
    else:
        assert protocol in SERVED_ELSEWHERE, f"{protocol.__name__} is not classed"


def test_every_contract_is_classed_by_where_it_is_served() -> None:
    """The control for the test above: a new contract must be placed, not default to remote, and
    no contract is in both classes."""
    assert {protocol for _, protocol, _ in CONTRACTS} == SERVED_BY_API | SERVED_ELSEWHERE
    assert not SERVED_BY_API & SERVED_ELSEWHERE


def test_a_contract_served_elsewhere_still_admits_api_where_its_table_says() -> None:
    """The exception above moves the remote case onto the per-operation table; this is the control
    that the table still carries ``api`` there, so the exception did not quietly drop it. Typed
    from the contract tables (M10 section 2, M09 section 2), not read from the declaration."""
    admitted = sorted(
        name
        for _, protocol, expected in CONTRACTS
        if protocol in SERVED_ELSEWHERE
        for name in expected
        if "api" in _ops(protocol)[name].spec.callers
    )
    assert admitted == sorted(
        {
            "proxy_fetch",
            "oauth_exchange",  # M05's code exchange, ruling R28 (oaf-kernel#185)
            "start_run",
            "get_run",
            "list_runs",
            "cancel_run",
            "send_input",
            "cancel_runs_of",
            "export_runs_for_tenant",
            "queue_health",
            "get_run_pins",
            "read_events",
            "create_pending_action",
            "get_pending_action",
            "list_pending_actions",
            "set_triggers_enabled_for",  # M11 section 2: M6 on publish and stop (oaf-triggers#30)
            "sample_watcher",  # M11: M08's test run takes a trigger's sample (#612)
            "answer_pending_action",
            "consume_approved_action",
            "get_run_settings",
            "update_run_settings",
            "get_web_access",  # OpenAgenticFramework#55
            "update_web_access",  # OpenAgenticFramework#55
            "get_step_items",  # phase 4, M8's pinned samples and preview (P4S-18)
            "list_run_steps",  # the run view's step rows (glue#356, oaf-kernel#223)
            # M6's and M8's write boundary reads the gate's change_risk (OpenAgenticFramework#597)
            "get_operation",
            # M05's generation collection keeps what live runs name (OpenAgenticFramework#35)
            "generations_in_use",
        }
    )


@pytest.mark.parametrize(("protocol", "name"), EVERY_OPERATION)
def test_a_caller_is_a_bare_service_name(protocol: type, name: str) -> None:
    """ADR 0020 point 3 (ruled 2026-10-31): the allow-list holds the bare service identity, which is
    what ``oaf.service_identities.service`` stores. An ``oaf-`` prefix is a silent 403 at
    integration time, and the probe contracts in the dependent are spelled that way."""
    for caller in _ops(protocol)[name].spec.callers:
        assert not caller.startswith("oaf-"), f"{name}: caller {caller!r} is prefixed"
        assert caller == caller.lower(), f"{name}: caller {caller!r} is not lower case"


@pytest.mark.parametrize(("module", "protocol", "expected"), CONTRACTS)
def test_paths_carry_the_module_and_major(module: str, protocol: type, expected: Expected) -> None:
    """The listener mounts these exact paths, and the dependents' tickets name them."""
    declared = contract_id(protocol)
    for name in _ops(protocol):
        assert (
            operation_path(declared.module, declared.major, name) == f"/internal/{module}/v1/{name}"
        )


TENANT_FIELD_NAMES = frozenset(
    {"tenant_id", "tenant", "workspace_id", "buyer_id", "admitted_tenants"}
)
# **Stated exception**, ruling R9: an operator call names a tenant as the **object** of the call,
# not as the caller's own tenant. M09's ``set_tenant_run_cap`` is the one such row; the contract
# states it, and the M09 file holds the same pair.
#
# **Second stated exception** (oaf-api#429 review): M3's ``verify_webhook_signature`` runs with no
# credential, before any job exists, so there is no tenant to derive. The endpoint row's tenant,
# which oaf-triggers read with the handle, only **narrows** the check: a handle of any other tenant
# answers ``valid: false``. It grants nothing and selects no tenant to act in.
M09_TENANT_FIELD_EXEMPTIONS = frozenset({("SetTenantRunCapRequest", "workspace_id")})
M03_TENANT_FIELD_EXEMPTIONS = frozenset({("VerifyWebhookSignature", "tenant_id")})
TENANT_FIELD_EXEMPTIONS = M09_TENANT_FIELD_EXEMPTIONS | M03_TENANT_FIELD_EXEMPTIONS


@pytest.mark.parametrize(("protocol", "name"), EVERY_OPERATION)
def test_no_request_model_names_a_tenant(protocol: type, name: str) -> None:
    """Rules 1 and design 8.2: a module never accepts a tenant id as an ordinary input; the callee
    derives it from the forwarded credential (ADR 0020 point 4). The one exception is R9's, stated
    in ``TENANT_FIELD_EXEMPTIONS`` by model and field, so it excuses that field and nothing else.

    This checks the request model's **own** fields, deliberately not nested ones:
    ``AuditEntry.tenant_id`` is the contract's own field, and M13 refuses an entry whose tenant is
    not the derived tenant (ruling R5). Recursing would fail on a field the contract requires.
    """
    request = _ops(protocol)[name].request_model
    named = _tenant_fields_named(request)
    assert not named, f"{name}: {request.__name__} names a tenant in {sorted(named)}"


def _tenant_fields_named(request: type[BaseModel]) -> set[str]:
    return {
        field
        for field in request.model_fields
        if field in TENANT_FIELD_NAMES and (request.__name__, field) not in TENANT_FIELD_EXEMPTIONS
    }


def test_the_tenant_rule_refuses_a_planted_tenant_field() -> None:
    """The rule's own negative control: a request naming a tenant is caught, and R9's exemption
    excuses its one model and field only, not the same field name on another model."""

    class PlantedRequest(BaseModel):
        tenant_id: str
        workspace_id: str

    class SetTenantRunCapRequest(BaseModel):  # the exempt model's name, with a second field
        workspace_id: str
        buyer_id: str

    assert _tenant_fields_named(PlantedRequest) == {"tenant_id", "workspace_id"}
    assert _tenant_fields_named(SetTenantRunCapRequest) == {"buyer_id"}


def test_the_tenant_field_exemptions_are_used_and_the_names_agree() -> None:
    """The control for the test above.

    Each exemption must name a field some declared request really has, so a stale exemption cannot
    sit waiting to excuse a later one. And the field names agree with the M09 file's own list, so
    the two tenant rules cannot drift apart.
    """
    present = {
        (op.request_model.__name__, field)
        for _, protocol, _expected in CONTRACTS
        for op in declared_operations(protocol)
        for field in op.request_model.model_fields
    }
    assert TENANT_FIELD_EXEMPTIONS <= present
    assert _M09.TENANT_FIELD_NAMES == TENANT_FIELD_NAMES
    # The M09 file states M09's exemption; M03's is stated here alone.
    assert _M09.TENANT_FIELD_EXEMPTIONS == M09_TENANT_FIELD_EXEMPTIONS


def test_only_the_two_teardown_calls_and_the_snapshot_skip_deduplication() -> None:
    """``deduplicated=False`` is for an operation idempotent by its own effect, or whose repeat is
    harmless. Exactly three: M01's revocation, whose effect removes what the idempotency row's
    tenant wall reads; M10's stop, whose callee keeps no idempotency tables; and M10's workspace
    snapshot (oaf-kernel#175), on the same callee, where a repeat only stores a second file of the
    run that M9 never names."""
    skipped = {
        f"{protocol.__name__}.{op.name}"
        for protocol in (
            IdentityInternalV1,
            VaultInternalV1,
            ProvidersInternalV1,
            ObservabilityInternalV1,
            FilesInternalV1,
            RunnerInternalV1,
            OrchestratorInternalV1,
        )
        for op in declared_operations(protocol)
        if not op.spec.deduplicated
    }
    assert skipped == {
        "IdentityInternalV1.revoke_run_credential",
        "RunnerInternalV1.stop_box",
        "RunnerInternalV1.snapshot_workspace",
        "RunnerInternalV1.begin_input",
        # M09's ask_host (OpenAgenticFramework#55): every poll for one host has the same logical
        # key, so a stored ``pending`` replayed to a later poll would hide the person's answer;
        # one card per run and host makes the repeat harmless.
        "OrchestratorInternalV1.ask_host",
    }
    for name in skipped:
        protocol_name, op_name = name.split(".")
        protocol = {
            "IdentityInternalV1": IdentityInternalV1,
            "RunnerInternalV1": RunnerInternalV1,
            "OrchestratorInternalV1": OrchestratorInternalV1,
        }
        assert _ops(protocol[protocol_name])[op_name].spec.mutating  # the key is still required


# ------------------------------------------------------- stated at the declaration, not defaulted

STATED_KEYWORDS = {"callers", "kinds", "mutating", "errors", "max_body_bytes", "returns_secret"}

INTERNAL_PROTOCOLS = {
    "m01_identity.py": "IdentityInternalV1",
    "m03_vault.py": "VaultInternalV1",
    "m04_providers.py": "ProvidersInternalV1",
    "m05_tools.py": "ToolsInternalV1",
    "m13_observability.py": "ObservabilityInternalV1",
    "m18_files.py": "FilesInternalV1",
    "m10_runner.py": "RunnerInternalV1",
    "m09_orchestrator.py": "OrchestratorInternalV1",
    "m11_triggers.py": "TriggersInternalV1",
    "m15_assistant.py": "AssistantInternalV1",
}


def _operation_keywords(source: pathlib.Path, protocol_name: str) -> dict[str, set[str]]:
    """Every ``@operation`` keyword actually written in the source, per operation.

    Read from the text because the decorator cannot tell a stated value from a defaulted one: an
    omitted ``max_body_bytes`` and an explicit ``DEFAULT_MAX_BODY_BYTES`` produce the same
    ``OperationSpec``, so no assertion over the spec can enforce the issue's requirement.
    """
    tree = ast.parse(source.read_text())
    found: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.ClassDef) and node.name == protocol_name):
            continue
        for member in node.body:
            if not isinstance(member, ast.AsyncFunctionDef | ast.FunctionDef):
                continue
            for decorator in member.decorator_list:
                if (
                    isinstance(decorator, ast.Call)
                    and isinstance(decorator.func, ast.Name)
                    and decorator.func.id == "operation"
                ):
                    found[member.name] = {kw.arg for kw in decorator.keywords if kw.arg}
    return found


@pytest.mark.parametrize(("module", "protocol", "expected"), CONTRACTS)
def test_every_operation_states_every_field_at_its_declaration(
    module: str, protocol: type, expected: Expected
) -> None:
    """Issue #62: the metadata is stated rather than defaulted.

    A default nobody chose is how a secret-returning operation ends up marked as not returning one,
    and that mistake is invisible to a test that compares values — the default and the stated value
    are equal. So this reads the declaration itself and requires all six keywords on every
    operation, which fails when a new operation leaves one off.
    """
    package = pathlib.Path(__file__).parents[1].parent / "src/oaf_kernel/contracts"
    matches = sorted(package.glob(f"{module}_*.py"))
    assert len(matches) == 1, f"{module}: expected one contract file, found {matches}"
    keywords = _operation_keywords(matches[0], INTERNAL_PROTOCOLS[matches[0].name])

    assert set(keywords) == set(expected), f"{module}: operations found in the source"
    for name, stated in keywords.items():
        # ``deduplicated`` is stated only where it is False; which operations those are is pinned by
        # ``test_only_the_two_teardown_calls_skip_deduplication``.
        assert stated - {"deduplicated"} == STATED_KEYWORDS, f"{name}: states {sorted(stated)}"


# ---------------------------------------------------------------- the declaration is mountable


async def _never_resolves(connection: Any, call: Any) -> Any:
    """``mount_internal`` requires a callable resolver; no call is served in these tests."""
    raise AssertionError("no call is made in a mount test")


@pytest.mark.parametrize(("module", "protocol", "expected"), CONTRACTS)
def test_the_contract_mounts_on_a_listener(module: str, protocol: type, expected: Expected) -> None:
    """What each dependent's listener does with this declaration (oaf-api#148, #120).

    ``mount_internal`` reads only the declaration at mount time, so this needs no database: it
    checks the declared module and major against the mount, resolves every operation's models, and
    refuses an implementation that is missing one. A mutating operation also forces the callee to
    name its idempotency schema, which is why the schema is passed here.
    """
    from fastapi import FastAPI

    impl = type(
        "Impl",
        (),
        {name: (lambda self, request: None) for name in expected},
    )()
    app = FastAPI()
    mount_internal(
        app,
        module,
        1,
        impl,
        protocol,
        engine=cast(Any, None),  # captured for the handler; untouched while mounting
        context_resolver=_never_resolves,
        idempotency_schema=f"{module}_test",
    )
    mounted = {route.path for route in app.routes if getattr(route, "path", "").startswith("/int")}
    assert mounted == {f"/internal/{module}/v1/{name}" for name in expected}


@pytest.mark.parametrize(("module", "protocol", "expected"), CONTRACTS)
def test_mounting_refuses_a_partial_implementation(
    module: str, protocol: type, expected: Expected
) -> None:
    """The negative control for the test above: an implementation missing one operation is a
    ``TypeError`` at mount, not a 404 found later."""
    from fastapi import FastAPI

    missing = sorted(expected)[0]
    impl = type(
        "Partial",
        (),
        {name: (lambda self, request: None) for name in expected if name != missing},
    )()
    with pytest.raises(TypeError) as raised:
        mount_internal(
            FastAPI(),
            module,
            1,
            impl,
            protocol,
            engine=cast(Any, None),
            context_resolver=_never_resolves,
            idempotency_schema=f"{module}_test",
        )
    assert missing in str(raised.value)


# ---------------------------------------------------------------- the wire carries what it claims

CIPHERTEXT = bytes([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0x80])  # as real AES-GCM: not valid UTF-8
SEED = b"\x9a\x0bcarried\xff"  # a TOTP seed is bytes, not text


def _sent(protocol: type, name: str, request: BaseModel, reply: dict[str, Any]) -> dict[str, Any]:
    """The JSON body the real client puts on the wire for one call.

    This drives ``internal_client``, not a copy of its serialisation, so it measures the path the
    dependent will use. ``reply`` must validate as the operation's response model: a swallowed
    error here would hide a call that never went out.
    """
    captured: dict[str, Any] = {}

    def respond(http_request: httpx.Request) -> httpx.Response:
        captured.update(json.loads(http_request.content))
        return httpx.Response(200, json=reply)

    client = internal_client(
        protocol,
        "http://callee",
        SecretStr("svc-token-probe"),
        transport=httpx.MockTransport(respond),
    )
    asyncio.run(getattr(client, name)(request))
    assert captured, f"{name}: nothing was sent"
    return captured


def test_a_sealed_blob_crosses_the_wire_unchanged() -> None:
    """``seal_installation_value`` returns ciphertext and ``open_installation_value`` takes it back.

    Arbitrary bytes do not survive JSON as text, so the wire models carry base64. Measured with a
    payload that is not valid UTF-8: an ASCII fixture passes whatever the encoding, which is why
    this adapter gap (oaf-kernel#63) survived until a real module needed it.
    """
    request = OpenInstallationValue(
        purpose="totp_seed", context="usr_1", sealed=base64.b64encode(CIPHERTEXT)
    )
    assert bytes(request.sealed) == CIPHERTEXT  # raw bytes in Python

    body = _sent(
        VaultInternalV1,
        "open_installation_value",
        request,
        {"value": base64.b64encode(SEED).decode()},
    )
    assert body["sealed"] == base64.b64encode(CIPHERTEXT).decode()
    assert bytes(OpenInstallationValue.model_validate(body).sealed) == CIPHERTEXT


def test_report_sealed_values_names_no_owner_and_crosses_the_wire() -> None:
    """oaf-kernel#142: ``oaf-auth`` reports for M1 only, so the owner is not a field and the callee
    fixes it to ``m01``; an ``owner`` a caller adds is dropped, never read. The counts cross as a
    list of entries and read back as the in-process ``{int: int}``."""
    assert set(ReportSealedValues.model_fields) == {"counts", "scanned_version"}
    asked = ReportSealedValues.model_validate_json(
        '{"owner": "m13", "counts": [{"version": 1, "count": 3}], "scanned_version": 2}'
    )
    assert not hasattr(asked, "owner") and asked.as_counts() == {1: 3}

    from oaf_kernel.internal.idempotency import idempotency_key

    report = ReportSealedValues(
        counts=[SealedValueCount(version=1, count=3), SealedValueCount(version=2, count=0)],
        scanned_version=2,
    )
    with idempotency_key("m01-sealed-report:probe"):
        body = _sent(VaultInternalV1, "report_sealed_values", report, {})
    assert body == {
        "counts": [{"version": 1, "count": 3}, {"version": 2, "count": 0}],
        "scanned_version": 2,
    }
    assert ReportSealedValues.model_validate_json(json.dumps(body)).as_counts() == {1: 3, 2: 0}
    assert set(InstallationScanVersion.model_fields) == {"version"}  # a number, never a key


def _entry(version: object = 1, count: object = 0) -> dict[str, object]:
    return {"version": version, "count": count}


TOP = MAX_SEALED_WIRE_NUMBER


@pytest.mark.parametrize(
    ("why", "body"),
    [
        # Review round 1: two raw entries for one version would collapse to one count.
        ("one version twice", {"counts": [_entry(1, 5), _entry(1, 0)], "scanned_version": 2}),
        ("a JSON object of counts", {"counts": {"1": 5, "01": 0}, "scanned_version": 2}),
        ("version as text", {"counts": [_entry("01", 0)], "scanned_version": 2}),
        ("count as text", {"counts": [_entry(1, "5")], "scanned_version": 2}),
        ("float count", {"counts": [_entry(1, 1.0)], "scanned_version": 2}),
        ("float version", {"counts": [_entry(1.0, 0)], "scanned_version": 2}),
        ("bool count", {"counts": [_entry(1, True)], "scanned_version": 2}),
        ("bool version", {"counts": [_entry(True, 0)], "scanned_version": 2}),
        ("negative count", {"counts": [_entry(1, -1)], "scanned_version": 2}),
        ("version 0", {"counts": [_entry(0, 1)], "scanned_version": 2}),
        ("count above the bound", {"counts": [_entry(1, TOP + 1)], "scanned_version": 2}),
        ("version above the bound", {"counts": [_entry(TOP + 1, 0)], "scanned_version": 2}),
        ("entry without a count", {"counts": [{"version": 1}], "scanned_version": 2}),
        ("scan version 0", {"counts": [], "scanned_version": 0}),
        ("scan version above the bound", {"counts": [], "scanned_version": TOP + 1}),
        ("bool scan version", {"counts": [], "scanned_version": True}),
        ("scan version as text", {"counts": [], "scanned_version": "2"}),
        ("float scan version", {"counts": [], "scanned_version": 2.0}),
        ("no scan version", {"counts": []}),
    ],
)
def test_report_sealed_values_refuses_a_malformed_request(why: str, body: dict[str, Any]) -> None:
    """Each is a 422 ``request.validation`` at the adapter, before the callee runs. Parsed the way
    the server parses a body (``model_validate_json``), so JSON's own types are what is checked."""
    with pytest.raises(ValidationError):
        ReportSealedValues.model_validate_json(json.dumps(body))


def test_report_sealed_values_admits_the_bounds() -> None:
    """The control for the bounds above: the largest value of each is admitted."""
    report = ReportSealedValues.model_validate_json(
        json.dumps({"counts": [_entry(TOP, TOP), _entry(1, 0)], "scanned_version": TOP})
    )
    assert report.as_counts() == {TOP: TOP, 1: 0}


def test_a_secret_crosses_a_returns_secret_operation_unmasked() -> None:
    """ADR 0020 amendment 7: on a ``returns_secret`` operation the adapter sends ``SecretStr``
    values unmasked in both directions. ``seal_installation_value`` carries the seed in its
    **request**, so without the flag the callee would seal a literal mask."""
    request = SealInstallationValue(
        purpose="totp_seed", context="usr_1", value=SecretStr(base64.b64encode(SEED).decode())
    )
    body = _sent(
        VaultInternalV1,
        "seal_installation_value",
        request,
        {"sealed": base64.b64encode(CIPHERTEXT).decode()},
    )
    assert base64.b64decode(body["value"]) == SEED


@contract(module="m99_masking", major=1)
class _MaskingProbe(Protocol):
    """A probe contract, for measuring the adapter itself rather than standing in for a module.

    Two operations over one request model: the only difference is ``returns_secret``. No real
    declaration can make this comparison, because an operation either needs its secret on the wire
    or must not carry one.
    """

    @operation(
        callers=frozenset({"auth"}),
        kinds=None,
        mutating=False,
        errors=(),
        max_body_bytes=ADR_DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,
    )
    async def revealing(self, request: SealInstallationValue) -> OpenedInstallationValue: ...

    @operation(
        callers=frozenset({"auth"}),
        kinds=None,
        mutating=False,
        errors=(),
        max_body_bytes=ADR_DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def masking(self, request: SealInstallationValue) -> OpenedInstallationValue: ...


def test_the_adapter_masks_a_secret_unless_the_operation_returns_one() -> None:
    """Measured through the adapter on two operations that differ only in ``returns_secret``.

    This is why the flag is stated per operation: the same request model, sent on the operation
    without the flag, arrives as a mask. A test that only dumped a ``SecretStr`` would pass on
    Pydantic's own behaviour and would still pass if the adapter leaked every secret.
    """
    request = SealInstallationValue(
        purpose="totp_seed", context="usr_1", value=SecretStr(base64.b64encode(SEED).decode())
    )
    reply = {"value": base64.b64encode(SEED).decode()}

    revealed = _sent(_MaskingProbe, "revealing", request, reply)
    masked = _sent(_MaskingProbe, "masking", request, reply)

    assert base64.b64decode(revealed["value"]) == SEED
    assert masked["value"] == "**********"


def test_the_response_direction_reveals_on_the_same_flag() -> None:
    """ADR 0020 amendment 7 says "in both directions", and the client tests above supply their own
    responses, so they measure only the request. The server serialises with the same ``_wire``, so
    the response direction is measured here at that function rather than left as a claim; a live
    mount needs a database and is the dependent's own suite (oaf-api#120).
    """
    from oaf_kernel.internal.http import _wire

    ops = {op.name: op for op in declared_operations(_MaskingProbe)}
    opened = OpenedInstallationValue(value=SecretStr(base64.b64encode(SEED).decode()))

    assert base64.b64decode(_wire(ops["revealing"], opened)["value"]) == SEED
    assert _wire(ops["masking"], opened)["value"] == "**********"


RUN_TOKEN = "run-token-planted-value"


def _engine_spec() -> dict[str, Any]:
    """A spec the box would accept: every ``EngineRunSpec`` field but the tokens and the fencing."""
    return {
        "definition": {
            "configuration": {"name": "Slice agent", "prompt": "Answer in one sentence."},
            "model": {
                "model": {"provider_id": "prv_1", "model_name": "model-a"},
                "provider_ids": ["prv_1"],
            },
            "engine_id": "minimal",
            "engine_version": "1",
        },
        "run_id": "run_1",
        "api_base_url": "http://broker:8081",
    }


def _box_spec(**overrides: Any) -> BoxSpec:
    fields: dict[str, Any] = {
        "run_id": "run_1",
        "fencing": 1,
        "kind": "agent",
        "image": "registry.example/minimal@sha256:" + "0" * 64,
        "limits": Limits(cpu=1, memory_mb=1024, disk_mb=2048, run_time_s=60),
        "run_token": SecretStr(RUN_TOKEN),
    }
    return BoxSpec(**{**fields, **overrides})


def _box_reply() -> dict[str, Any]:
    return {
        "id": "box_1",
        "run_id": "run_1",
        "fencing": 1,
        "backend": "fake",
        "runner_id": None,
        "status": "running",
        "created_at": datetime(2026, 11, 10, tzinfo=UTC).isoformat(),
    }


def test_the_run_token_crosses_start_box_unmasked() -> None:
    """P2-G4: ``BoxSpec.run_token`` is the one channel the run credential's value travels between
    services, and the runner writes it into the box. Sent masked, the box would hold a literal
    mask and every call it made would be ``auth.unauthenticated``."""
    from oaf_kernel.internal.idempotency import idempotency_key

    with idempotency_key("start-box:run_1:1"):
        body = _sent(RunnerInternalV1, "start_box", _box_spec(), _box_reply())
    assert body["run_token"] == RUN_TOKEN


def test_every_kind_start_run_admits_short_of_run_can_record_the_run_s_scope() -> None:
    """``startRun`` checks ``authorize`` and then calls ``record_run_scope`` under the same
    credential, so a kind admitted by ``startRun`` and ``authorize`` but not by
    ``record_run_scope`` passes the check and fails to queue. ``run`` is refused by the
    orchestrator before both, until child runs are built."""
    start = _ops(OrchestratorInternalV1)["start_run"].spec.kinds
    checked = _ops(IdentityInternalV1)["authorize"].spec.kinds
    recorded = _ops(IdentityInternalV1)["record_run_scope"].spec.kinds
    assert start is not None and checked is not None and recorded is not None
    assert start <= checked
    assert start <= recorded, f"refused at record_run_scope: {sorted(start - recorded)}"


def test_an_internal_authorize_carries_the_operation_it_is_serving() -> None:
    """R16, oaf-api#495: an ``approval_link`` is admitted only while M1 is serving M9's approve or
    reject, and M9 serves them in ``oaf-orchestrator``, where the gateway's ``CURRENT_OPERATION``
    was never set — a ``ContextVar`` does not cross a process boundary. The operation therefore
    travels in the request, and this measures the body the real client sends: without the field on
    the wire M1 sees no operation and refuses every link, which is what oaf-api#495 reports.
    """
    target = Target(ref=TargetRef(kind="pending_action", id="pact_" + "0" * 32))
    body = _sent(
        IdentityInternalV1,
        "authorize",
        AuthorizeRequest(
            action=ANSWER_ACTION.name, target=target, operation_id="approvePendingAction"
        ),
        {},
    )
    assert body["operation_id"] == "approvePendingAction"
    assert body["action"] == "pending_action.answer"
    # Optional, so a caller on an earlier kernel still validates (ADR 0021 point 8); an absent
    # operation is sent as ``None`` and refuses a link rather than widening it.
    assert (
        _sent(IdentityInternalV1, "authorize", AuthorizeRequest(action="run.start"), {})[
            "operation_id"
        ]
        is None
    )


def test_a_confirmation_read_carries_the_operation_and_the_target_it_confirms() -> None:
    """R26 with R12 option A (oaf-kernel#228): the draft of an ``assistant_change`` is rendered by
    M06 or M08, and M09 creates the pending action in ``oaf-orchestrator``, where neither the
    gateway's ``CURRENT_OPERATION`` nor the binding the owning module resolved was ever set -- a
    ``ContextVar`` does not cross a process boundary. Both therefore travel in the request, and
    this measures the body the real client sends: without them on the wire M1 sees no operation and
    no binding, and refuses every confirmation the assistant's run asks for.
    """
    workflow = TargetRef(kind="workflow", id="wfl_" + "0" * 32)
    body = _sent(
        WorkflowsInternalV1,
        "approval_view",
        WorkflowApprovalViewRequest(
            workflow_id=workflow.id,
            revision=3,
            operation_id="createPendingAction",
            confirmed_target=workflow,
        ),
        {"view": {"content_hash": "a" * 64, "diff": []}},
    )
    assert body["operation_id"] == "createPendingAction"
    assert body["confirmed_target"] == {"kind": "workflow", "id": workflow.id}
    assert body["workflow_id"] == workflow.id

    # The same call for an agent target, on M06's row: the kind of the confirmed target decides
    # which of the two modules renders the draft (M09 section 3).
    agent = TargetRef(kind="agent", id="agt_" + "1" * 32)
    body = _sent(
        AgentsInternalV1,
        "approval_view",
        AgentApprovalViewRequest(
            agent_id=agent.id,
            revision=3,
            operation_id="createPendingAction",
            confirmed_target=agent,
        ),
        {"view": {"content_hash": "b" * 64, "diff": "- old\n+ new"}},
    )
    assert body["operation_id"] == "createPendingAction"
    assert body["confirmed_target"] == {"kind": "agent", "id": agent.id}

    # Optional, so a caller on an earlier kernel still validates (ADR 0021 point 8); absent, both
    # travel as ``None``, which refuses the assistant's run rather than widening it.
    earlier = _sent(
        WorkflowsInternalV1,
        "approval_view",
        WorkflowApprovalViewRequest(workflow_id=workflow.id, revision=3),
        {"view": {"content_hash": "c" * 64, "diff": []}},
    )
    assert earlier["operation_id"] is None and earlier["confirmed_target"] is None


def test_every_operation_m9_sends_for_an_answer_is_one_m1_admits_a_link_for() -> None:
    """The two halves of the link rule live in two contracts: M9 derives the operation from the
    answer decision and M1 admits a link only for ``APPROVAL_LINK_OPERATIONS``. A rename on one
    side alone would leave every link refused with nothing failing, so they are compared here.
    ``submit`` is absent from M9's map on purpose: a link never answers a form."""
    assert set(ANSWER_OPERATIONS.values()) == set(APPROVAL_LINK_OPERATIONS)
    assert set(ANSWER_OPERATIONS) == {"approve", "reject"}
    assert "submit" not in ANSWER_OPERATIONS


def test_the_operation_m9_sends_for_a_link_read_is_one_m1_admits_read_only() -> None:
    """oaf-kernel#220: M9 names ``PENDING_ACTION_READ_OPERATION`` when a link reads its action, and
    M1 admits a link for it only as a read. It must never be an answer operation, or M1 would spend
    the link on a read; and the read operations must never include the list."""
    assert {PENDING_ACTION_READ_OPERATION} == set(APPROVAL_LINK_READ_OPERATIONS)
    assert not APPROVAL_LINK_READ_OPERATIONS & APPROVAL_LINK_OPERATIONS
    assert "listPendingActions" not in APPROVAL_LINK_READ_OPERATIONS
    declared = _ops(OrchestratorInternalV1)["get_pending_action"].spec.kinds
    assert "approval_link" in declared
    listed = _ops(OrchestratorInternalV1)["list_pending_actions"].spec.kinds
    assert "approval_link" not in listed


def test_a_triggered_start_can_record_its_run_s_scope() -> None:
    """``start_triggered_run`` records the run's scope under the firing's ``job`` credential, as
    every start does under its caller's, so a kind it admits that ``record_run_scope`` refuses
    fails every real triggered start at that call (oaf-api#420)."""
    start = _ops(OrchestratorInternalV1)["start_triggered_run"].spec.kinds
    recorded = _ops(IdentityInternalV1)["record_run_scope"].spec.kinds
    assert start is not None and recorded is not None
    assert start == frozenset({"job"})
    assert start <= recorded, f"refused at record_run_scope: {sorted(start - recorded)}"


class _BodyOnly:
    """The two things the adapter's body reader asks of a request: its headers and its stream."""

    def __init__(self, body: bytes) -> None:
        self.headers = {"content-length": str(len(body))}
        self._body = body

    async def stream(self) -> Any:
        yield self._body


@pytest.mark.parametrize("target", ["absent", None])
async def test_a_triggered_start_without_a_target_is_request_validation(target: Any) -> None:
    """oaf-kernel#216: ``target`` is required with no default, so a body that leaves it out, or
    sends null, is 422 ``request.validation`` at the adapter, before M9 runs; it never becomes a
    diagnostic run."""
    from oaf_kernel.internal.http import _read_body

    op = _ops(OrchestratorInternalV1)["start_triggered_run"]
    assert "request.validation" in op.spec.errors
    body: dict[str, Any] = {
        "trigger_id": "trg_planted",
        "firing_key": "firing-1",
        "input": {},
        "limits": {"max_running": 1, "max_starts_per_minute": 60},
        "run_id": "run_planted",
        "source_node_id": None,
    }
    if target != "absent":
        body["target"] = target
    with pytest.raises(ApiError) as refused:
        await _read_body(_BodyOnly(json.dumps(body).encode()), op)  # type: ignore[arg-type]
    assert (refused.value.code, refused.value.status) == ("request.validation", 422)
    assert [e["loc"] for e in refused.value.details["errors"]] == [["target"]]

    # Control: the same body naming the diagnostic target parses.
    body["target"] = {"kind": "diagnostic", "id": "diagnostic", "version": 1}
    parsed = await _read_body(_BodyOnly(json.dumps(body).encode()), op)  # type: ignore[arg-type]
    assert parsed.model.target.kind == "diagnostic"  # type: ignore[attr-defined]


async def test_a_triggered_start_without_its_source_node_field_is_request_validation() -> None:
    """oaf-orchestrator#104: ``source_node_id`` is required with no default, as ``target`` is, so
    a body that leaves the field out is 422 ``request.validation`` at the adapter; a caller cannot
    fall back to the first trigger node by saying nothing. ``null`` is a value: a trigger that
    names no node."""
    from oaf_kernel.internal.http import _read_body

    op = _ops(OrchestratorInternalV1)["start_triggered_run"]
    body: dict[str, Any] = {
        "trigger_id": "trg_planted",
        "firing_key": "firing-1",
        "input": {},
        "limits": {"max_running": 1, "max_starts_per_minute": 60},
        "run_id": "run_planted",
        "target": {"kind": "workflow", "id": "wf_" + "1" * 32, "version": 1},
    }
    with pytest.raises(ApiError) as refused:
        await _read_body(_BodyOnly(json.dumps(body).encode()), op)  # type: ignore[arg-type]
    assert (refused.value.code, refused.value.status) == ("request.validation", 422)
    assert [e["loc"] for e in refused.value.details["errors"]] == [["source_node_id"]]

    # Controls: a node id parses, and so does an explicit null.
    for node in ("webhook_1", None):
        body["source_node_id"] = node
        parsed = await _read_body(_BodyOnly(json.dumps(body).encode()), op)  # type: ignore[arg-type]
        assert parsed.model.source_node_id == node  # type: ignore[attr-defined]


def test_engine_spec_cannot_be_changed_through_the_spec() -> None:
    """Stored read-only all the way down, so neither a token nor a new ``run_id`` can be put in
    through ``spec.engine_spec``; and ``json.dumps`` refuses the stored form outright, so it is
    written only through ``engine_spec_document``."""
    spec = _box_spec(engine_spec=_engine_spec())
    assert spec.engine_spec is not None
    with pytest.raises(TypeError):
        spec.engine_spec["broker_token"] = "planted-secret"  # type: ignore[index]
    with pytest.raises(TypeError):
        spec.engine_spec["run_id"] = "run_2"  # type: ignore[index]
    with pytest.raises(TypeError):
        spec.engine_spec["definition"]["engine_id"] = "other"
    with pytest.raises(TypeError):
        json.dumps(spec.engine_spec)


def test_an_engine_spec_replaced_behind_the_frozen_model_never_goes_out() -> None:
    """The remaining path: the value replaced past the frozen model (``object.__setattr__``). Every
    way out runs the full check: the adapter's revealing ``_wire``, ``model_dump`` in both modes,
    ``model_dump_json`` and the spec file. A token added, ``run_id`` changed and the definition
    removed are each refused, and no refusal quotes the planted value."""
    from pydantic_core import PydanticSerializationError

    from oaf_kernel.internal.http import _wire

    start_box = _ops(RunnerInternalV1)["start_box"]
    replaced: list[dict[str, Any]] = [
        {**_engine_spec(), "broker_token": "planted-secret"},
        {**_engine_spec(), "note": SecretStr("planted-secret")},
        {**_engine_spec(), "run_id": "run_2"},
        {k: v for k, v in _engine_spec().items() if k != "definition"},
    ]
    dumps: list[Callable[[BoxSpec], object]] = [
        lambda built: _wire(start_box, built),
        lambda built: built.model_dump(mode="json"),
        lambda built: built.model_dump(),
        lambda built: built.model_dump_json(),
    ]
    for planted in replaced:
        spec = _box_spec(engine_spec=_engine_spec())
        object.__setattr__(spec, "engine_spec", planted)
        for dump in dumps:
            with pytest.raises(PydanticSerializationError) as refused:
                dump(spec)
            assert "planted-secret" not in str(refused.value)
        with pytest.raises(ValueError) as refused_file:
            spec.engine_spec_document()
        assert "planted-secret" not in str(refused_file.value)


def test_engine_spec_is_copied_in_and_out() -> None:
    """The caller's mapping and a dump's mapping are both copies: changing either leaves the
    spec as it was validated."""
    given = _engine_spec()
    spec = _box_spec(engine_spec=given)
    given["broker_token"] = "planted-secret"
    assert spec.engine_spec is not None and "broker_token" not in spec.engine_spec
    dumped = spec.model_dump()["engine_spec"]
    dumped["fencing"] = 9
    assert "fencing" not in spec.engine_spec
    assert json.loads(spec.engine_spec_document()) == _engine_spec()


def test_stop_box_carries_no_secret_and_is_not_revealing() -> None:
    """The control for the test above: the flag is per operation, and ``stop_box`` has nothing to
    reveal, so it stays on the masking path."""
    assert not _ops(RunnerInternalV1)["stop_box"].spec.returns_secret
    assert not _annotation_holds(StopBoxRequest, SecretStr)


def test_the_broker_secrets_cross_unmasked_where_they_must() -> None:
    """The three secret-bearing operations the broker and the runner use, measured at ``_wire``
    (the same function the client and the server serialise with): the broker token ``M01`` mints,
    the run credential hash in the grant the broker forwards (ruling R2), and the provider key M3
    hands the broker (R22). Each would be a literal mask without ``returns_secret``."""
    from oaf_kernel.internal.http import _wire

    identity = _ops(IdentityInternalV1)
    vault = _ops(VaultInternalV1)
    token = BrokerToken(token=SecretStr("broker-token-planted"))
    assert _wire(identity["issue_broker_token"], token)["token"] == "broker-token-planted"

    grant = BrokerGrant(
        tenant_id="ten_" + "0" * 32,
        run_id="run_1",
        version_ref="agent:agt_1:1",
        bound_connection_ids=frozenset(),
        providers=frozenset({"prv_1"}),
        run_credential_hash=SecretStr("run-hash-planted"),
    )
    wired = _wire(identity["resolve_broker_token"], grant)
    assert wired["run_credential_hash"] == "run-hash-planted"
    assert wired["expires_at"] is None  # optional: a grant without one is not cached
    dated = grant.model_copy(update={"expires_at": datetime(2026, 11, 16, 12, 0, tzinfo=UTC)})
    back = identity["resolve_broker_token"].response_model.model_validate(
        _wire(identity["resolve_broker_token"], dated)
    )
    assert back.expires_at == datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
    assert wired["providers"] == ["prv_1"]  # a frozenset goes out as a list
    asked = ResolveBrokerToken(
        token_hash=SecretStr("token-hash-planted"), source=BrokerBinding(box_address="10.0.0.2")
    )
    assert _wire(identity["resolve_broker_token"], asked)["token_hash"] == "token-hash-planted"

    key = vault["credential_for_broker_provider"].response_model.model_validate(
        {"kind": "api_key", "fields": {"api_key": "provider-key-planted"}}
    )
    assert _wire(vault["credential_for_broker_provider"], key)["fields"] == {
        "api_key": "provider-key-planted"
    }


def test_an_injected_secret_crosses_unmasked() -> None:
    """``injection_for_run`` hands the broker the secret it writes to the box's tmpfs (way 3,
    oaf-runner#4): without ``returns_secret`` the box would get a literal mask."""
    from oaf_kernel.internal.http import _wire

    vault = _ops(VaultInternalV1)
    value = vault["injection_for_run"].response_model.model_validate(
        {"kind": "username_password", "fields": {"username": "u", "password": "injected-planted"}}
    )
    assert _wire(vault["injection_for_run"], value)["fields"] == {
        "username": "u",
        "password": "injected-planted",
    }


@pytest.mark.parametrize("flag", [None, "false", 0, "no"])
def test_injection_for_run_refuses_a_flag_that_is_not_a_boolean(flag: object) -> None:
    """ADR 0017: never into a box on a remote runner. A missing, string or numeric
    ``on_remote_runner`` is refused at validation rather than coerced to ``False``."""
    model = _ops(VaultInternalV1)["injection_for_run"].request_model
    body: dict[str, object] = {"connection_id": "con_1"}
    if flag is not None:
        body["on_remote_runner"] = flag
    with pytest.raises(ValidationError):
        model.model_validate(body)
    for accepted in (True, False):  # the nearest accepted input
        assert model.model_validate({**body, "on_remote_runner": accepted}).on_remote_runner is (
            accepted
        )


def test_a_usage_record_crosses_the_wire_with_its_call_id() -> None:
    """``record_usage`` carries what the broker derives itself (``call_id`` is also its
    idempotency key) and the stored row, with its ``Decimal`` cost, validates as the reply."""
    from oaf_kernel.internal.idempotency import idempotency_key

    op = _ops(ProvidersInternalV1)["record_usage"]
    with idempotency_key("usage:call_1"):  # the broker's call id is the key
        sent = _sent(
            ProvidersInternalV1,
            "record_usage",
            op.request_model.model_validate(
                {
                    "call_id": "call_1",
                    "run_id": "run_1",
                    "version_ref": "agent:agt_1:1",
                    "provider_id": "prv_1",
                    "requested_model": "m-requested",
                    "answered_model": "m-answered",
                    "input_tokens": 10,
                    "output_tokens": 2,
                    "cached_tokens": None,
                    "latency_ms": 5,
                    "status": "ok",
                }
            ),
            {
                "id": "use_1",
                "source": "broker",
                "call_id": "call_1",
                "run_id": "run_1",
                "version_ref": "agent:agt_1:1",
                "provider_id": "prv_1",
                "requested_model": "m-requested",
                "answered_model": "m-answered",
                "input_tokens": 10,
                "output_tokens": 2,
                "cached_tokens": None,
                "estimated_cost": "0.0000123456",
                "latency_ms": 5,
                "status": "ok",
                "label_step_id": None,
                "label_agent_version": None,
                "engine_mismatch": False,
                "at": "2026-11-16T00:00:00Z",
            },
        )
    assert sent["call_id"] == "call_1"
    assert sent["answered_model"] == "m-answered"


def test_a_retried_usage_record_is_stored_once() -> None:
    """A retry of ``record_usage`` with the same ``call_id`` (and so the same idempotency key)
    crosses the wire twice and leaves exactly one usage row: M04 section 2b, "a retried record is
    stored once". The callee here is ``FakeProviders`` behind the real client."""
    from oaf_kernel.context import Actor, TenantContext
    from oaf_kernel.contracts.m04_providers import ProviderCreate, UsageRecordIn
    from oaf_kernel.fakes.m03_vault import FakeVault
    from oaf_kernel.fakes.m04_providers import FakeProviders
    from oaf_kernel.internal.idempotency import idempotency_key

    def ctx(kind: Any, actor: Any) -> TenantContext:
        return TenantContext(
            tenant_id="tenant_a",
            actor=Actor(kind=actor, id=f"{actor}-a"),
            credential=kind,
            credential_hash=SecretStr(f"planted-hash-{kind}"),
            source="ui" if kind == "session" else "system",
            request_id="req_1",
        )

    async def scenario() -> tuple[list[str], int, list[str]]:
        vault = FakeVault()
        providers = FakeProviders(vault=vault)
        admin, run = ctx("session", "user"), ctx("run", "run")
        await vault.create_initial_master_key()
        await vault.create_tenant_key(admin)
        created = await providers.create_provider(
            admin, ProviderCreate(kind="openai", name="p", key=SecretStr("sk-planted"))
        )
        keys: list[str] = []

        async def respond(http_request: httpx.Request) -> httpx.Response:
            keys.append(http_request.headers.get("idempotency-key", ""))
            record = UsageRecordIn.model_validate_json(http_request.content)
            stored = await providers.record_usage(run, record)
            return httpx.Response(200, content=stored.model_dump_json())

        client = internal_client(
            ProvidersInternalV1,
            "http://callee",
            SecretStr("svc-token-probe"),
            transport=httpx.MockTransport(respond),
        )
        record = UsageRecordIn(
            call_id="call_1",
            run_id="run_1",
            version_ref="agent:agt_1:1",
            provider_id=created.id,
            requested_model=created.models[0].model_name,
            answered_model=None,
            input_tokens=10,
            output_tokens=2,
            cached_tokens=None,
            latency_ms=5,
            status="ok",
        )
        ids = []
        with idempotency_key("usage:call_1"):  # the broker's call id is the key
            for _ in range(2):  # the original and its retry
                ids.append((await client.record_usage(record)).id)  # type: ignore[attr-defined]
        # Only the broker's rows: creating the provider's key test records one with source
        # ``platform``.
        broker_rows = [r for r in providers.usage_records(run) if r.source == "broker"]
        return ids, len(broker_rows), keys

    ids, rows, keys = asyncio.run(scenario())
    assert len(keys) == 2 and keys[0] == keys[1] == "usage:call_1"  # both calls went out
    assert ids[0] == ids[1]
    assert rows == 1


def _secret_bytes_in(annotation: Any) -> bool:
    """Whether ``SecretBytes`` appears anywhere in an annotation. See ``_annotation_holds``."""
    return _annotation_holds(annotation, SecretBytes)


def test_no_wire_model_uses_secret_bytes() -> None:
    """Why the wire models carry base64 text rather than the contract's ``SecretBytes``.

    The adapter reveals a secret to its raw value before serialising (``internal.http._wire`` ->
    ``_reveal`` -> ``to_jsonable_python``), so the model's own serializer never runs and raw bytes
    are encoded as UTF-8. A seed and a sealed blob are arbitrary bytes, so a value that is not valid
    UTF-8 raises and one that happens to be valid crosses unharmed — which is why the fixture here
    is deliberately invalid UTF-8 and why an ASCII fixture would have hidden this (oaf-kernel#63).
    The sweep then holds the design in place, so the annotation is not "simplified" back later.
    """
    from oaf_kernel.internal.http import _reveal

    class Raw(BaseModel):
        value: SecretBytes

    with pytest.raises(UnicodeDecodeError):
        to_jsonable_python(_reveal(Raw(value=SecretBytes(SEED)).model_dump(mode="python")))

    assert _secret_bytes_in(Raw.model_fields["value"].annotation)  # the detector itself fires
    # A tag is not somewhere a secret can hide -- nor is metadata the allowlist refuses, which the
    # field-form rule rejects but this detector must still see into, because a refused field form
    # fails one test and a blind secret detector fails none.
    assert _secret_bytes_in(Annotated[SecretBytes, Tag("x")])
    assert _secret_bytes_in(Annotated[SecretBytes, Json] | None)
    assert _secret_bytes_in(SealInstallationValue) is False

    checked = 0
    for _, protocol, _expected in CONTRACTS:
        for name, op in _ops(protocol).items():
            for model in (op.request_model, op.response_model):
                for field, info in model.model_fields.items():
                    assert not _secret_bytes_in(info.annotation), (
                        f"{name}: {model.__name__}.{field} holds SecretBytes, which cannot be sent"
                    )
                    checked += 1
    assert checked >= len(ALL_EXPECTED), "the sweep inspected nothing"


# ---------------------------------------------------------------- the models are the declared ones


def test_the_signup_key_outcome_is_the_contract_s_two_words() -> None:
    """T16: ``already_created`` is how a retry of a single-use row answers."""
    assert SignupTenantKeyOutcome(outcome="created").outcome == "created"
    assert SignupTenantKeyOutcome(outcome="already_created").outcome == "already_created"
    with pytest.raises(ValueError):
        SignupTenantKeyOutcome(outcome="done")  # type: ignore[arg-type]


# ------------------------------------------- no one field admits a template from both email subsets

# The members only one subset admits, typed from the contract's own two lines rather than imported
# from the kernel, for the reason the tables above give: a detector built out of the aliases it
# checks agrees with whatever they become. ``password_reset`` is in **both** subsets (self-service
# reset forwards no credential; admin-triggered reset carries a session), so it belongs to neither
# set here and a field admitting only it spans nothing.
UNTENANTED_ONLY: frozenset[str] = frozenset({"verify_email"})
TENANTED_ONLY: frozenset[str] = frozenset(
    {"invitation", "support_grant_requested", "alert", "pending_action", "buyer_restored"}
)


def _literal_members(annotation: Any, seen: frozenset[type] = frozenset()) -> frozenset[str]:
    """Every string a ``Literal`` anywhere under ``annotation`` admits, through a union, a list, a
    dict, a ``NewType`` and a nested model, to any depth.

    The claim is deliberately narrow, and narrower than it first reads: these are the strings the
    **literals** admit, not every string a field could hold. A field typed ``str`` admits every
    template and is invisible here, which is why
    ``test_each_sender_declares_one_subset_as_its_template_type`` pins the senders' own annotations
    separately. ``seen`` stops a self-referencing model recursing for ever.
    """
    annotation = _without_metadata(annotation)
    if (supertype := getattr(annotation, "__supertype__", None)) is not None:
        return _literal_members(supertype, seen)
    if get_origin(annotation) is Literal:
        return frozenset(str(arg) for arg in get_args(annotation))
    if get_origin(annotation) is type:
        return frozenset()  # type[T] holds the class, not a T
    members: frozenset[str] = frozenset()
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        if annotation in seen:
            return members
        for info in annotation.model_fields.values():
            members |= _literal_members(info.annotation, seen | {annotation})
        return members
    if _is_named_tuple(annotation):
        for field in get_type_hints(annotation).values():
            members |= _literal_members(field, seen)
        return members
    for arg in get_args(annotation):
        members |= _literal_members(arg, seen)
    return members


def _spans_both_email_subsets(annotation: Any) -> bool:
    """Whether a template from each subset can reach the same operation — the union defect, spelled
    any way at all."""
    members = _literal_members(annotation)
    return bool(members & UNTENANTED_ONLY) and bool(members & TENANTED_ONLY)


class _Recursive(BaseModel):
    """A self-referencing wire model, so the walker's ``seen`` guard is exercised by a test rather
    than trusted. Nothing declares one; it exists for the control below."""

    template: TenantedEmailTemplate
    nested: "_Recursive | None" = None


def test_no_declared_operation_can_be_asked_for_both_email_subsets() -> None:
    """The 2026-11-02 amendment's reason to exist, held in place one layer below the prose.

    ``EmailTemplate`` names every template for reference and is a parameter type on nothing: an
    operation that could be asked for ``verify_email`` (sent on a path that forwards no credential)
    and for ``invitation`` (sent under one) is the contradiction the split removed. The rule is
    written over the values an operation's models admit rather than over the alias, so it holds
    whether the union is spelled ``EmailTemplate``, written out as one flat ``Literal``, rebuilt
    from the two subsets at the point of use, reached through a nested model, or split across two
    fields.

    **Per operation, not per field**, and that is a correction: an earlier version of this test
    asked whether a single field admitted both subsets, which permitted a request carrying one
    field per subset. That is the same operation serving both paths, which is precisely what the
    amendment broke apart, so the boundary was in the wrong place.

    It cannot be enforced at the declaration: ``@operation`` validates its own keywords and never
    looks inside the request model, so a sender declared with the union mounts and serves. This
    sweep is the enforcement, and the test below is the control that it can fail.
    """
    checked = 0
    for _, protocol, _expected in CONTRACTS:
        for name, op in _ops(protocol).items():
            for model in (op.request_model, op.response_model):
                assert not _spans_both_email_subsets(model), (
                    f"{name}: {model.__name__} can carry templates from both email subsets; an "
                    "operation sends tenanted mail or untenanted mail, never both"
                )
                checked += 1
    assert checked == 2 * len(ALL_EXPECTED), "the sweep inspected something other than every model"


def test_the_email_subset_rule_refuses_an_operation_that_could_be_asked_for_both() -> None:
    """The control for the rule above, in both directions.

    The planted models are what the amendment forbids and the rule must reject each of them; the
    two real senders are what it must permit, because a rule that rejected those as well would hold
    nothing in place.

    ``TwoSenders`` is the case that moved the boundary. An earlier version of this test asserted it
    was *allowed*, on the ground that no single field admitted both subsets. That was wrong: an
    operation whose request carries a tenanted template and an untenanted one is the operation the
    split broke apart, whichever field each arrives in. ``DeeplyWrapped`` and ``EitherMessage`` are
    the two shapes that walked straight through the per-field version.
    """

    class SendAnyEmail(BaseModel):
        template: EmailTemplate
        to: str

    class Wraps(BaseModel):
        inner: SendAnyEmail

    class DeeplyWrapped(BaseModel):
        items: list[list[SendAnyEmail]]

    class EitherMessage(BaseModel):
        mail: SendEmail | SendUntenantedEmail

    class TwoSenders(BaseModel):
        tenanted: TenantedEmailTemplate
        untenanted: UntenantedEmailTemplate

    @contract(module="m99_email", major=1)
    class _UnionSenderProbe(Protocol):
        @operation(
            callers=frozenset({"auth"}),
            kinds=None,
            mutating=True,
            errors=(),
            max_body_bytes=ADR_DEFAULT_MAX_BODY_BYTES,
            returns_secret=False,
        )
        async def send_any_email(self, request: SendAnyEmail) -> SendResult: ...

    planted = _ops(_UnionSenderProbe)["send_any_email"].request_model
    assert planted is SendAnyEmail
    for model in (SendAnyEmail, Wraps, DeeplyWrapped, EitherMessage, TwoSenders):
        assert _spans_both_email_subsets(model), model.__name__
    for ok in (SendEmail, SendUntenantedEmail, RecordAudit, _Recursive):
        assert not _spans_both_email_subsets(ok), ok.__name__

    assert _spans_both_email_subsets(EmailTemplate)
    assert _spans_both_email_subsets(UntenantedEmailTemplate | TenantedEmailTemplate)
    assert _spans_both_email_subsets(Literal["verify_email", "invitation"])
    assert _spans_both_email_subsets(list[EmailTemplate])
    assert _spans_both_email_subsets(dict[str, EmailTemplate])
    assert _spans_both_email_subsets(EmailTemplate | None)
    assert _spans_both_email_subsets(NewType("AnyTemplate", EmailTemplate))  # type: ignore[misc]
    # ``type[T]`` holds the class rather than a value of it, as the other walkers in this file also
    # read it; a field holding the alias itself sends no mail.
    assert not _spans_both_email_subsets(type[EmailTemplate])
    assert not _spans_both_email_subsets(TenantedEmailTemplate)
    assert not _spans_both_email_subsets(UntenantedEmailTemplate)
    assert not _spans_both_email_subsets(Literal["password_reset"])
    assert not _spans_both_email_subsets(str)


def test_each_sender_declares_one_subset_as_its_template_type() -> None:
    """Where the rule above stops, closed for the senders that exist.

    ``_literal_members`` reads literals, so a ``template`` field typed ``str`` would admit every
    template and be invisible to it — and ``test_a_wire_model_uses_only_the_declared_field_forms``
    permits plain ``str``, as it should, because ``to`` and every id are strings. A value-based rule
    cannot close that; an inventory can.

    So two things are asserted. Each sender's own annotation is pinned, by its subset's members:
    widening one to ``str``, to the derived alias or to the other subset fails here. And **every**
    field named ``template`` on **every** declared model is accounted for — today there are exactly
    two — so a third one, however it is typed, fails this test rather than slipping past a rule that
    only reads literals.
    """
    senders = ((SendEmail, TenantedEmailTemplate), (SendUntenantedEmail, UntenantedEmailTemplate))
    for model, subset in senders:
        annotation = model.model_fields["template"].annotation
        assert get_origin(annotation) is Literal, f"{model.__name__}.template is {annotation!r}"
        assert get_args(annotation) == get_args(subset), model.__name__

    carrying = sorted(
        f"{name}.{model.__name__}"
        for _, protocol, _expected in CONTRACTS
        for name, op in _ops(protocol).items()
        for model in (op.request_model, op.response_model)
        if "template" in model.model_fields
    )
    assert carrying == ["send_email.SendEmail", "send_untenanted_email.SendUntenantedEmail"]


def test_the_email_template_alias_is_derived_from_the_two_subsets() -> None:
    """The contract derives ``EmailTemplate`` from the two subsets "rather than restated, so the
    three cannot drift apart" — and that changes how the alias reads.

    ``get_args`` on a union of two ``Literal``s returns **the two Literals**, not the seven strings:
    Python does not flatten them. So a helper that enumerated the templates with a single
    ``get_args`` call gets two type objects and no names, and needs one more level. Measured on this
    repository's interpreter, and asserted here so the next author finds the answer rather than the
    surprise.
    """
    assert get_args(UntenantedEmailTemplate) == ("verify_email", "password_reset")
    assert get_args(TenantedEmailTemplate) == (
        "password_reset",
        "invitation",
        "support_grant_requested",
        "alert",
        "pending_action",
        "buyer_restored",
    )
    assert get_args(EmailTemplate) == (UntenantedEmailTemplate, TenantedEmailTemplate)
    assert _literal_members(EmailTemplate) == frozenset(
        get_args(UntenantedEmailTemplate) + get_args(TenantedEmailTemplate)
    )
    assert "password_reset" in _literal_members(UntenantedEmailTemplate) & _literal_members(
        TenantedEmailTemplate
    )


def test_each_operation_is_paired_with_its_own_models() -> None:
    """The client refuses a model that is not the operation's own, so the pairing is part of the
    contract rather than a convention. ``read_installation_secret`` answers with the contract's own
    ``SecretValue``, not a wrapper."""
    vault = _ops(VaultInternalV1)
    assert vault["create_tenant_key_for_signup"].request_model is SignupTenantKey
    assert vault["create_tenant_key_for_signup"].response_model is SignupTenantKeyOutcome
    assert vault["read_installation_secret"].request_model is ReadInstallationSecret
    assert vault["read_installation_secret"].response_model.__name__ == "SecretValue"
    assert vault["seal_installation_value"].request_model is SealInstallationValue
    assert vault["seal_installation_value"].response_model is SealedInstallationValue
    assert vault["open_installation_value"].request_model is OpenInstallationValue
    assert vault["open_installation_value"].response_model is OpenedInstallationValue
    assert vault["installation_scan_version"].request_model is InstallationScanVersionQuery
    assert vault["installation_scan_version"].response_model is InstallationScanVersion
    assert vault["report_sealed_values"].request_model is ReportSealedValues
    assert vault["report_sealed_values"].response_model is SealedValuesReported
    assert vault["mint_for_run"].request_model is MintForRun
    assert vault["mint_for_run"].response_model is RunMintedCredential  # id required on the wire
    assert vault["revoke_minted"].request_model is RevokeMinted
    assert vault["revoke_minted"].response_model is MintedRevoked
    assert vault["use_secret"].request_model is UseSecret
    assert vault["use_secret"].response_model.__name__ == "SecretValue"

    observability = _ops(ObservabilityInternalV1)
    assert observability["record_audit"].request_model is RecordAudit
    assert observability["record_audit"].response_model is Recorded
    assert observability["record_installation_audit"].request_model is RecordInstallationAudit
    assert observability["email_delivery_configured"].request_model is EmailDeliveryQuery
    assert observability["email_delivery_configured"].response_model is EmailDeliveryState
    assert observability["send_email"].request_model is SendEmail
    assert observability["send_email"].response_model is SendResult
    assert observability["send_untenanted_email"].request_model is SendUntenantedEmail
    assert observability["send_untenanted_email"].response_model is SendResult
    assert observability["telemetry_settings"].request_model is TelemetrySettingsQuery
    assert observability["telemetry_settings"].response_model is TelemetrySettingsState
    assert observability["notify_pending_action"].request_model is NotifyPendingActionRequest
    assert observability["notify_pending_action"].response_model is Recorded

    identity = _ops(IdentityInternalV1)
    assert identity["list_members_with_role"].request_model is MembersWithRole
    assert identity["list_members_with_role"].response_model is Members

    assert vault["credential_for_broker_provider"].request_model is BrokerProviderCredential
    assert vault["credential_for_broker_provider"].response_model.__name__ == "SecretValue"
    assert vault["credential_for_broker"].request_model is BrokerCredential
    assert vault["credential_for_broker"].response_model.__name__ == "SecretValue"

    tools = _ops(ToolsInternalV1)
    assert tools["get_connection"].request_model is GetConnection
    assert tools["get_connection"].response_model is ConnectionInfo
    assert tools["route_specs"].request_model is RouteSpecsRequest
    assert tools["route_specs"].response_model is RouteSpecs
    assert tools["package_mounts"].request_model is PackageMountsRequest
    assert tools["package_mounts"].response_model is PackageMounts
    assert tools["get_trust_policy"].request_model is TrustPolicyQuery
    assert tools["get_trust_policy"].response_model is TrustRoot  # the contract's own model
    assert tools["mcp_server_route"].request_model is McpServerRouteRequest
    assert tools["mcp_server_route"].response_model is McpServerRoute
    assert tools["get_watcher_connection"].request_model is GetConnection
    assert tools["get_watcher_connection"].response_model is ConnectionInfo
    assert tools["describe_tool"].request_model is ToolRef
    assert tools["describe_tool"].response_model is ToolDescriptor
    assert tools["describe_tools"].request_model is DescribeToolsRequest
    assert tools["describe_tools"].response_model is DescribedTools
    assert tools["catalogue_approval_view"].request_model is CatalogueApprovalViewRequest
    assert tools["catalogue_approval_view"].response_model is CatalogueImportView
    assert tools["report_connection_needs_attention"].request_model is ReportNeedsAttention
    assert tools["report_connection_needs_attention"].response_model is NeedsAttentionReported
    assert tools["request_token_refresh"].request_model is RequestTokenRefresh
    assert tools["request_token_refresh"].response_model is TokenRefreshOutcome
    assert tools["get_release_generation"].request_model is GetReleaseGeneration
    assert tools["get_release_generation"].response_model is ReleaseGeneration
    assert tools["current_release_generation"].request_model is CurrentReleaseGenerationQuery
    assert tools["current_release_generation"].response_model is ReleaseGeneration

    pairs = {
        "authorize": (AuthorizeRequest, Authorized),
        "record_run_scope": (RecordRunScope, RunScopeRecorded),
        "revoke_run_credential": (RevokeRunCredential, RunCredentialRevoked),
        "issue_broker_token": (IssueBrokerToken, BrokerToken),
        "bind_broker_token": (BindBrokerToken, BrokerTokenBound),
        "revoke_broker_tokens": (RevokeBrokerTokens, BrokerTokensRevoked),
        "resolve_broker_token": (ResolveBrokerToken, BrokerGrant),  # the contract's own model
        "is_credential_live": (CredentialLiveQuery, CredentialLive),
    }
    for name, (request, response) in pairs.items():
        assert identity[name].request_model is request, name
        assert identity[name].response_model is response, name

    providers = _ops(ProvidersInternalV1)
    assert providers["get_provider_route"].request_model is GetProviderRoute
    assert providers["get_provider_route"].response_model is ProviderRoute
    assert providers["get_run_spend"].request_model is GetRunSpend
    assert providers["get_run_spend"].response_model is RunSpend  # the contract's own model
    assert providers["get_prices"].request_model is GetPrices
    assert providers["get_prices"].response_model is PriceAnswer

    files = _ops(FilesInternalV1)
    assert files["create_run_file"].request_model is CreateRunFile
    assert files["create_run_file"].response_model is RunFileCreated
    assert files["get_file"].request_model is GetFile
    assert files["get_file"].response_model is FileMeta  # the contract's own models
    assert files["issue_download_link"].request_model is IssueDownloadLink
    assert files["issue_download_link"].response_model is Link
    assert files["get_installation_object_for_run"].request_model is GetInstallationObjectForRun
    assert files["get_installation_object_for_run"].response_model is InstallationObjectChunk
    assert files["store_file"].request_model is StoreIntakeFile
    assert files["store_file"].response_model is FileMeta

    runner = _ops(RunnerInternalV1)
    assert runner["proxy_fetch"].request_model is OutboundRequest
    assert runner["proxy_fetch"].response_model is OutboundResponse
    assert runner["oauth_exchange"].request_model is OAuthExchangeRequest
    assert runner["oauth_exchange"].response_model is OutboundResponse
    assert runner["start_box"].request_model is BoxSpec  # the contract's own models, both ways
    assert runner["start_box"].response_model is Box
    assert runner["stop_box"].request_model is StopBoxRequest
    assert runner["stop_box"].response_model is BoxStopped


def test_the_kernel_default_is_the_adr_s_number() -> None:
    """Pins the kernel's constant to ADR 0020 amendment 8's figure, independently of the tables
    above. Without this, changing ``DEFAULT_MAX_BODY_BYTES`` would move the constant and every
    declaration that names it together, and nothing would notice."""
    assert DEFAULT_MAX_BODY_BYTES == ADR_DEFAULT_MAX_BODY_BYTES == 1048576


def test_the_sealed_value_purpose_is_narrowed_to_the_one_the_caller_may_use() -> None:
    """R23: ``oaf-auth`` is the only caller of seal/open and may use purpose ``totp_seed`` only.

    The declaration states that rather than leaving it to the callee, so a call naming another
    purpose is refused by the adapter's own validation. ``email_link`` stays on the in-process
    Protocol, which is how M13 seals a queued email link, so this asserts the two are not the same
    type — widening the wire model back would make the restriction depend on remembering to check
    it in oaf-api.
    """
    for model in (SealInstallationValue, OpenInstallationValue):
        assert get_args(model.model_fields["purpose"].annotation) == ("totp_seed",), (
            f"{model.__name__}.purpose admits more than the caller may use"
        )
        with pytest.raises(ValidationError):
            model.model_validate(
                {"purpose": "email_link", "context": "eml_1", "value": "x", "sealed": "eA=="}
            )

    # get_type_hints, not __annotations__: the latter is the source text under PEP 563, where
    # get_args of a string returns nothing and the comparison below would fail on a declaration that
    # is correct. Resolving the hint keeps this test about the contract rather than about the file's
    # use of a future import.
    in_process = get_args(get_type_hints(InstallationSecrets.seal_installation_value)["purpose"])
    assert set(in_process) == {"totp_seed", "email_link"}, "the in-process purposes changed"


def test_the_audit_entry_detector_sees_a_wrapped_or_nested_entry() -> None:
    """The control for the detector itself.

    ``Wrapper`` holds a plain ``AuditEntry``, which even a direct comparison catches; the list,
    optional, mapped and nested fixtures are the ones that fail against a shallow detector, and so
    they are what stops the rule above silently binding nothing on an operation that wraps its
    entry. The negative fixtures include ``type[AuditEntry]``, which holds a class rather than an
    entry.
    """

    class Wrapper(BaseModel):
        entry: AuditEntry

    class Batch(BaseModel):
        entries: list[AuditEntry]

    class Optional_(BaseModel):
        entry: AuditEntry | None

    class Nested(BaseModel):
        wrapped: Wrapper

    class Mapped(BaseModel):
        entries: dict[str, AuditEntry]

    class HoldsTheClass(BaseModel):
        entry_class: type[AuditEntry]

    for model in (Wrapper, Batch, Optional_, Nested, Mapped, RecordAudit, RecordInstallationAudit):
        assert _carries_audit_entry(model), model.__name__
    for model in (SignupTenantKey, SealInstallationValue, MembersWithRole, HoldsTheClass):
        assert not _carries_audit_entry(model), model.__name__

    # The walker on raw annotations, not only through a model's fields: a detector that recursed
    # into models but answered False for every bare annotation would pass the loops above.
    assert _annotation_holds(AuditEntry, AuditEntry)
    assert _annotation_holds(list[AuditEntry], AuditEntry)
    assert _annotation_holds(AuditEntry | None, AuditEntry)
    assert _annotation_holds(NewType("Aliased", AuditEntry), AuditEntry)
    assert not _annotation_holds(type[AuditEntry], AuditEntry)
    assert not _annotation_holds(str, AuditEntry)


def test_the_secret_bytes_detector_sees_a_wrapped_or_nested_field() -> None:
    """The control for that detector, mirroring the audit one.

    Without this, reverting the walker to a direct comparison is caught by nothing: no wire model
    nests a ``SecretBytes`` today, so the shallow and recursive forms agree on every real input, and
    the sweep's own fixture is a plain field. Measured as a survivor in a mutation pass over the
    detector itself.
    """

    class Plain(BaseModel):
        value: SecretBytes

    class Optional_(BaseModel):
        value: SecretBytes | None

    class Many(BaseModel):
        values: list[SecretBytes]

    class Nested(BaseModel):
        inner: Plain

    class Mapped(BaseModel):
        values: dict[str, SecretBytes]

    class HoldsTheClass(BaseModel):
        kind: type[SecretBytes]

    for model in (Plain, Optional_, Many, Nested, Mapped):
        assert _secret_bytes_in(model), model.__name__
    for model in (SealInstallationValue, OpenInstallationValue, RecordAudit, HoldsTheClass):
        assert not _secret_bytes_in(model), model.__name__

    # As in the audit control: raw annotations too, or a detector broken for everything except a
    # model class would give identical results here.
    assert _secret_bytes_in(SecretBytes)
    assert _secret_bytes_in(list[SecretBytes])
    assert _secret_bytes_in(SecretBytes | None)
    assert _secret_bytes_in(NewType("AliasedSecret", SecretBytes))
    assert not _secret_bytes_in(type[SecretBytes])
    assert not _secret_bytes_in(SecretStr)

    # A subclass of SecretBytes is still a secret, and a PEP 695 alias must be followed into its
    # value; neither is reachable by an identity check or a bare get_args() walk.
    class SubSecretBytes(SecretBytes):
        pass

    type AliasSecretBytes = SecretBytes

    class Subclassed(BaseModel):
        value: SubSecretBytes

    class Aliased(BaseModel):
        value: AliasSecretBytes

    assert _secret_bytes_in(SubSecretBytes)
    assert _secret_bytes_in(AliasSecretBytes)
    assert _secret_bytes_in(Subclassed)
    assert _secret_bytes_in(Aliased)


def test_a_secret_bytes_wire_field_is_refused_at_declaration() -> None:
    """A ``SecretBytes`` wire field is refused when the contract is resolved, not at call time.

    The adapter reveals a secret to its raw bytes before serialising (``_wire`` -> ``_reveal`` ->
    ``to_jsonable_python``), and a key, seed or sealed blob is arbitrary bytes, so a value that is
    not valid UTF-8 raises ``UnicodeDecodeError`` on the wire (oaf-kernel#63). A wire model
    therefore carries bytes as base64 text (``Base64Bytes``, or a ``SecretStr`` holding base64 on a
    ``returns_secret`` operation), and ``declared_operations`` refuses ``SecretBytes`` before any
    value can reach the wire, naming the field and the base64 alternative.
    """

    non_utf8 = SecretBytes(b"\xde\xad\xbe\xef")  # a key need not be UTF-8 text

    class RequestWithSecretBytes(BaseModel):
        payload: SecretBytes

    class ResponseWithSecretBytes(BaseModel):
        payload: SecretBytes

    class NestedSecretBytes(BaseModel):
        inner: RequestWithSecretBytes

    class Response(BaseModel):
        ok: bool

    # The value that used to fail only at serialisation: constructing it is fine, declaring it is
    # what the adapter now refuses.
    assert (
        RequestWithSecretBytes(payload=non_utf8).payload.get_secret_value() == b"\xde\xad\xbe\xef"
    )

    @contract(module="m99_secret_bytes_request", major=1)
    class _RequestProbe(Protocol):
        @operation(
            callers=frozenset({"auth"}),
            kinds=None,
            mutating=False,
            errors=(),
            max_body_bytes=ADR_DEFAULT_MAX_BODY_BYTES,
            returns_secret=True,
        )
        async def reveal(self, request: RequestWithSecretBytes) -> Response: ...

    with pytest.raises(ValueError) as raised:
        declared_operations(_RequestProbe)
    message = str(raised.value)
    assert "RequestWithSecretBytes.payload" in message
    assert "base64" in message

    @contract(module="m99_secret_bytes_response", major=1)
    class _ResponseProbe(Protocol):
        @operation(
            callers=frozenset({"auth"}),
            kinds=None,
            mutating=False,
            errors=(),
            max_body_bytes=ADR_DEFAULT_MAX_BODY_BYTES,
            returns_secret=True,
        )
        async def reveal(self, request: Response) -> ResponseWithSecretBytes: ...

    with pytest.raises(ValueError) as raised:
        declared_operations(_ResponseProbe)
    assert "ResponseWithSecretBytes.payload" in str(raised.value)
    assert "base64" in str(raised.value)

    @contract(module="m99_secret_bytes_nested", major=1)
    class _NestedProbe(Protocol):
        @operation(
            callers=frozenset({"auth"}),
            kinds=None,
            mutating=False,
            errors=(),
            max_body_bytes=ADR_DEFAULT_MAX_BODY_BYTES,
            returns_secret=True,
        )
        async def reveal(self, request: NestedSecretBytes) -> Response: ...

    with pytest.raises(ValueError) as raised:
        declared_operations(_NestedProbe)
    assert "NestedSecretBytes.inner" in str(raised.value)
    assert "base64" in str(raised.value)


def test_a_secret_bytes_subclass_or_alias_wire_field_is_refused_at_declaration() -> None:
    """The two annotation shapes an identity check and a bare ``get_args()`` walk both miss.

    A field typed as a subclass of ``SecretBytes`` reaches the wire with raw bytes just like
    ``SecretBytes`` itself, and ``typing.get_args()`` returns nothing for a PEP 695 alias, so a
    field typed ``type Payload = SecretBytes`` skipped the check entirely.
    """

    class SubSecretBytes(SecretBytes):
        pass

    type AliasSecretBytes = SecretBytes

    class RequestWithSubclass(BaseModel):
        payload: SubSecretBytes

    class RequestWithAlias(BaseModel):
        payload: AliasSecretBytes

    class Response(BaseModel):
        ok: bool

    @contract(module="m99_secret_bytes_subclass", major=1)
    class _SubclassProbe(Protocol):
        @operation(
            callers=frozenset({"auth"}),
            kinds=None,
            mutating=False,
            errors=(),
            max_body_bytes=ADR_DEFAULT_MAX_BODY_BYTES,
            returns_secret=True,
        )
        async def reveal(self, request: RequestWithSubclass) -> Response: ...

    with pytest.raises(ValueError) as raised:
        declared_operations(_SubclassProbe)
    assert "RequestWithSubclass.payload" in str(raised.value)
    assert "base64" in str(raised.value)

    @contract(module="m99_secret_bytes_alias", major=1)
    class _AliasProbe(Protocol):
        @operation(
            callers=frozenset({"auth"}),
            kinds=None,
            mutating=False,
            errors=(),
            max_body_bytes=ADR_DEFAULT_MAX_BODY_BYTES,
            returns_secret=True,
        )
        async def reveal(self, request: RequestWithAlias) -> Response: ...

    with pytest.raises(ValueError) as raised:
        declared_operations(_AliasProbe)
    assert "RequestWithAlias.payload" in str(raised.value)
    assert "base64" in str(raised.value)


# The field forms a wire model may use. Anything outside this set fails the test below rather than
# reaching the annotation walker, which is what makes that walker sufficient: the models are
# produced here, so the input is constrained instead of the reader being taught every form.
# ``Decimal`` is ``BoxSpec.max_spend``'s, a scalar the walkers read like ``float``.
ALLOWED_FIELD_TYPES: frozenset[Any] = frozenset(
    {str, int, float, bool, bytes, Decimal, SecretStr, AuditEntry, datetime, AwareDatetime}
)


def _field_form_is_allowed(annotation: Any) -> bool:
    """Whether a field form is one the walkers above read correctly.

    **Stated exception: ``Any``.** Where a contract types a field ``Any`` (M09's run ``input`` and
    ``output``, event ``payload``, ledger ``result``, ``form_values``: caller-supplied JSON the
    platform does not interpret), the field is admitted, because the contract requires it and a
    wire model cannot narrow a contract's type. It is admitted on a stated reading rather than
    because the walkers see into it: pydantic validates an ``Any`` field to plain JSON on the
    receiving side, so what arrives there is never an ``AuditEntry``, a ``SecretStr`` or a
    ``Literal`` and no detector rule is about it. Every other field of the same model is still
    held to the forms below.

    A ``NamedTuple`` (M09's event position, from ``run_events``) is admitted when its own fields
    are, and the walkers read its fields the same way.
    """
    annotation = _without_metadata(annotation)
    if annotation in ALLOWED_FIELD_TYPES or annotation is Base64Bytes or annotation is Any:
        return True
    if get_origin(annotation) is Literal:
        return True
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return all(
            _field_form_is_allowed(info.annotation) for info in annotation.model_fields.values()
        )
    if _is_named_tuple(annotation):
        hints = get_type_hints(annotation)
        # Every field typed: ``collections.namedtuple``'s fields have no hint, and pydantic reads
        # them as ``Any``, which is admitted below only where it is stated.
        return set(hints) == set(annotation._fields) and all(
            _field_form_is_allowed(field) for field in hints.values()
        )
    origin, args = get_origin(annotation), get_args(annotation)
    # ``frozenset[T]`` is M01's (``RunScope``, ``BrokerGrant``): one element type, read through
    # ``get_args`` exactly as ``list[T]`` is, and sent as a list.
    # ``Mapping[str, T]`` is ``BoxSpec.engine_spec``'s, stored read-only; read as ``dict`` is.
    if origin in (list, frozenset, dict, Mapping, UnionType, Union):
        return all(arg is type(None) or _field_form_is_allowed(arg) for arg in args)
    # ``tuple[T, ...]``, the homogeneous form only (``Target.parents``): its arguments are the
    # element type and ``Ellipsis``, so the walkers see the element type. A fixed-length
    # ``tuple[A, B]`` is still refused.
    if origin is tuple and len(args) == 2 and args[1] is Ellipsis:
        return _field_form_is_allowed(args[0])
    return False


# The contracts whose models may type a field ``Any`` (see ``_field_form_is_allowed``). M09 states
# several; M10 states one, ``BoxSpec.engine_spec`` (S0-1, ``dict | None``). The walkers cannot see
# into either, so it is admitted nowhere else.
ANY_ADMITTED = frozenset({OrchestratorInternalV1, RunnerInternalV1})
# By operation, for one more stated reading: ``ToolsInternalV1.describe_tool`` (oaf-engines#30)
# answers a ``ToolDescriptor``, whose ``input_schema`` and ``output_schema`` are JSON Schema
# documents (``dict[str, Any]``) from the catalogue, and the operation returns no secret.
# ``describe_tools`` answers the same descriptors, one per ref, and returns no secret either.
# ``TriggersInternalV1.sample_watcher`` (OpenAgenticFramework#612) is another: its answer's
# ``item`` is the run input a poll would give (an RSS item, JSON), and a connector watcher's
# ``params`` in the request are the trigger's own settings; it returns no secret.
ANY_ADMITTED_OPERATIONS = frozenset(
    {
        (ToolsInternalV1, "describe_tool"),
        (ToolsInternalV1, "describe_tools"),
        (TriggersInternalV1, "sample_watcher"),
    }
)
# **Stated exception** to "never on an operation that returns a secret", by operation: ``start_box``
# returns a secret because its request carries the run token, and its ``engine_spec`` is ``Any``.
# It is admitted because ``BoxSpec`` refuses, at construction, an ``engine_spec`` that is not plain
# JSON, so there is no ``SecretStr`` or ``SecretBytes`` in it for ``_wire`` to reveal;
# ``test_engine_spec_cannot_hide_a_secret_from_the_reveal`` is what holds that.
ANY_ON_A_SECRET_OPERATION = frozenset({"start_box"})


def _holds_any(annotation: Any, seen: frozenset[type] = frozenset()) -> bool:
    """Whether ``Any`` occurs anywhere in an annotation, nested models and NamedTuples included."""
    annotation = _without_metadata(annotation)
    if annotation is Any:
        return True
    if annotation in ALLOWED_FIELD_TYPES:  # a leaf the field-form rule admits whole (AuditEntry)
        return False
    if isinstance(annotation, type) and annotation in seen:
        return False
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        inner = seen | {annotation}
        return any(_holds_any(i.annotation, inner) for i in annotation.model_fields.values())
    if _is_named_tuple(annotation):
        hints = get_type_hints(annotation)
        return set(hints) != set(annotation._fields) or any(
            _holds_any(h, seen | {annotation}) for h in hints.values()
        )
    return any(_holds_any(arg, seen) for arg in get_args(annotation))


@pytest.mark.parametrize(("protocol", "name"), EVERY_OPERATION)
def test_any_is_typed_only_where_a_contract_states_it(protocol: type, name: str) -> None:
    """``Any`` is admitted on a stated reading, not because the detectors see into it: an
    ``AuditEntry`` or a ``SecretBytes`` inside an ``Any`` field is invisible to them, and on a
    secret-returning call ``_wire`` would reveal and serialise it (oaf-kernel#63). So it is held to
    the contracts that state it, and never on an operation that returns a secret."""
    op = _ops(protocol)[name]
    models = (op.request_model, op.response_model)
    if any(_holds_any(m) for m in models):
        assert protocol in ANY_ADMITTED or (protocol, name) in ANY_ADMITTED_OPERATIONS, (
            f"{name}: Any outside the contracts that state it"
        )
        if name not in ANY_ON_A_SECRET_OPERATION:
            assert not op.spec.returns_secret, f"{name}: Any on an operation that returns a secret"


def test_engine_spec_cannot_hide_a_secret_from_the_reveal() -> None:
    """The control behind ``ANY_ON_A_SECRET_OPERATION``: a secret in ``engine_spec`` never reaches
    ``_wire``, because the spec cannot be built with one. Nested, too, since the reveal walks the
    whole mapping."""
    for planted in (
        {"run_id": "run_1", "token": SecretStr("planted-secret")},
        {"run_id": "run_1", "definition": {"deep": [SecretStr("planted-secret")]}},
        {"run_id": "run_1", "blob": SecretBytes(b"planted-secret")},
    ):
        with pytest.raises(ValidationError) as refused:
            _box_spec(engine_spec=planted)
        assert "planted-secret" not in str(refused.value)
    assert ANY_ON_A_SECRET_OPERATION == {"start_box"}
    assert _ops(RunnerInternalV1)["start_box"].spec.returns_secret


def test_the_any_walker_sees_every_nesting() -> None:
    """The control for the rule above."""

    class Inner(BaseModel):
        blob: dict[str, Any]

    class Outer(BaseModel):
        items: list[Inner] | None

    class Clean(BaseModel):
        name: str
        when: list[_PositionProbe]

    assert _holds_any(dict[str, Any]) and _holds_any(Outer) and _holds_any(list[Any] | None)
    assert _holds_any(collections.namedtuple("Untyped", ["entry"]))
    assert not _holds_any(Clean)


def test_a_wire_model_uses_only_the_declared_field_forms() -> None:
    """Every request and response model is built from an enumerated set of field forms.

    This is the bound behind the annotation walker above. Rather than teaching the walker every
    exotic annotation Python can express -- a ``NewType``, a ``type[T]``, a generic alias, a
    forward reference -- the models these contracts declare are held to the forms the walker
    understands. A future author who needs another form fails here, which is the moment somebody
    should decide whether the detectors still see it, instead of discovering later that one went
    quietly blind.
    """
    checked = 0
    for _, protocol, _expected in CONTRACTS:
        for name, op in _ops(protocol).items():
            for model in (op.request_model, op.response_model):
                for field, info in model.model_fields.items():
                    assert _field_form_is_allowed(info.annotation), (
                        f"{name}: {model.__name__}.{field} is {info.annotation!r}, a form the "
                        "annotation walker does not understand; add it there and here together"
                    )
                    checked += 1
    assert checked >= len(ALL_EXPECTED), "the sweep inspected nothing"


def test_the_field_form_rule_refuses_a_form_the_walker_cannot_read() -> None:
    """The control: a rule that accepts everything bounds nothing."""
    assert _field_form_is_allowed(str)
    assert _field_form_is_allowed(list[str])
    assert _field_form_is_allowed(dict[str, SecretStr])
    assert _field_form_is_allowed(AuditEntry | None)
    assert not _field_form_is_allowed(NewType("Odd", str))
    assert not _field_form_is_allowed(type[AuditEntry])
    assert not _field_form_is_allowed(SecretBytes)
    assert not _field_form_is_allowed(set[str])
    assert not _field_form_is_allowed(tuple[int, int])  # a fixed-length alias, not a NamedTuple
    assert not _field_form_is_allowed(tuple[set[str], ...])  # held to its element type
    assert _field_form_is_allowed(tuple[str, ...])
    assert _field_form_is_allowed(frozenset[str])
    assert _field_form_is_allowed(Mapping[str, Any] | None)
    assert not _field_form_is_allowed(Mapping[str, set[str]])
    assert not _field_form_is_allowed(frozenset[set[str]])
    assert not _field_form_is_allowed(tuple)  # a bare tuple class has no _fields to read
    assert not _field_form_is_allowed(collections.namedtuple("Untyped", ["entry"]))
    # ``Annotated[T, ...]`` is held to ``T``: an allowed tag admits nothing ``T`` would not.
    assert _field_form_is_allowed(Annotated[str, Tag("x")])
    assert _field_form_is_allowed(Annotated[list[str], Tag("x")] | Annotated[AuditEntry, Tag("y")])
    assert _field_form_is_allowed(Annotated[dict[str, Any], Tag("x"), WithJsonSchema({})])
    assert not _field_form_is_allowed(Annotated[set[str], Tag("x")])
    # ... and metadata outside the allowlist is still refused, element type notwithstanding. Both
    # of these change what travels: a ``Json[str]`` field sends a JSON string, and the serializer
    # dumps the secret in clear. See ``ALLOWED_FIELD_METADATA``.
    assert not _field_form_is_allowed(Annotated[dict[str, Any], Json])
    assert not _field_form_is_allowed(
        Annotated[SecretStr, PlainSerializer(lambda v: v.get_secret_value(), return_type=str)]
    )
    # Nested is where a future author would put one: an allowed arm under ``| None`` passes, a
    # refused one does not, and that is the position pydantic keeps in ``FieldInfo.annotation``.
    assert _field_form_is_allowed(Annotated[str, Tag("x")] | None)
    assert not _field_form_is_allowed(Annotated[dict[str, Any], Json] | None)


class _PositionProbe(NamedTuple):
    epoch: int
    seq: int


class _OddTupleProbe(NamedTuple):
    odd: set[str]


class _AuditTupleProbe(NamedTuple):
    entry: AuditEntry


class _TemplateTupleProbe(NamedTuple):
    template: EmailTemplate


def test_the_field_form_rule_reads_the_forms_m09_states() -> None:
    """The three forms M09's contract uses that no earlier contract did, each admitted for its
    stated reason and each control showing the rule still refuses beside it."""
    assert _field_form_is_allowed(Any)
    assert _field_form_is_allowed(dict[str, Any])
    assert _field_form_is_allowed(dict[str, Any] | None)
    assert _field_form_is_allowed(AwareDatetime | None)
    assert _field_form_is_allowed(_PositionProbe)
    assert _field_form_is_allowed(_PositionProbe | None)
    assert not _field_form_is_allowed(_OddTupleProbe)  # a NamedTuple is held to its fields
    assert not _field_form_is_allowed(dict[str, set[str]])  # ``Any`` excuses itself, not neighbours


def test_the_walkers_see_into_a_named_tuple() -> None:
    """Admitting a ``NamedTuple`` is sound only because the walkers read its fields: without this,
    an ``AuditEntry`` or a template in one would be invisible to every rule in this file."""
    assert _annotation_holds(_AuditTupleProbe, AuditEntry)
    assert _annotation_holds(_AuditTupleProbe | None, AuditEntry)
    assert not _annotation_holds(_PositionProbe, AuditEntry)
    assert _spans_both_email_subsets(_TemplateTupleProbe)
    assert not _spans_both_email_subsets(_PositionProbe)


def test_the_field_form_rule_admits_the_ordinary_scalars() -> None:
    """The other direction of the rule above, and the reason it is worth stating.

    A rule that refuses a legitimate change gets relaxed until it stops checking, so the ordinary
    JSON scalars an author would reach for must pass without a decision. ``float`` was missing and
    is the case that found this; the forms the rule still refuses are refused deliberately.
    """
    for form in (str, int, float, bool, bytes, Decimal, SecretStr, Base64Bytes, datetime):
        assert _field_form_is_allowed(form), form
    for form in (list[float], dict[str, int], float | None, Literal["a", "b"]):
        assert _field_form_is_allowed(form), form


# --- oaf-api#429: M11's signing secrets over M3's listener ---------------------------------------


def _verify_body(**override: object) -> dict[str, object]:
    body: dict[str, object] = {
        "tenant_id": "ten_0",
        "secret_id": "sec_0",
        "endpoint_id": "0f0e0d0c-0b0a-4908-8706-050403020100",
        "algorithm": "hmac-sha256",
        "message": base64.b64encode(b"v1:1700000000::{}").decode(),
        "signature": base64.b64encode(b"\x00" * 32).decode(),
    }
    body.update(override)
    return body


def test_verify_carries_a_full_webhook_body_and_refuses_more() -> None:
    """The largest signed message (a 1 MiB body plus its prefix) fits the operation's body cap as
    base64 with the JSON around it; one byte more is refused by the model, before any vault."""
    largest = base64.b64encode(b"x" * WEBHOOK_MESSAGE_MAX_BYTES).decode()
    assert len(json.dumps(_verify_body(message=largest))) < VERIFY_WEBHOOK_MAX_BODY_BYTES
    assert VerifyWebhookSignature.model_validate(_verify_body(message=largest))
    over = base64.b64encode(b"x" * (WEBHOOK_MESSAGE_MAX_BYTES + 1)).decode()
    with pytest.raises(ValidationError):
        VerifyWebhookSignature.model_validate(_verify_body(message=over))


@pytest.mark.parametrize(
    "override",
    [
        {"algorithm": "hmac-sha1"},
        {"message": "not base64!"},
    ],
)
def test_verify_request_refuses_what_no_endpoint_can_send(override: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        VerifyWebhookSignature.model_validate(_verify_body(**override))


def test_verify_tenant_is_optional() -> None:
    """oaf-api#429: oaf-triggers has no tenant before the check (A79 never answers one), so the
    request is valid without it, and keeps it when a caller does send one."""
    body = _verify_body()
    del body["tenant_id"]
    assert VerifyWebhookSignature.model_validate(body).tenant_id is None
    assert VerifyWebhookSignature.model_validate({**body, "tenant_id": None}).tenant_id is None
    assert VerifyWebhookSignature.model_validate(_verify_body()).tenant_id == "ten_0"
    assert not VerifyWebhookSignature.model_fields["tenant_id"].is_required()


def test_verify_answer_is_a_yes_or_no_only() -> None:
    assert set(WebhookSignatureVerdict.model_fields) == {"valid"}


def test_replace_and_delete_name_the_endpoint_they_are_bound_to() -> None:
    """A handle alone is not enough: a request about one endpoint names it, so the vault can refuse
    another endpoint's secret in the same tenant."""
    value = {"kind": "api_key", "fields": {"api_key": "x"}}
    for model, body in (
        (ReplaceWebhookSecret, {"secret_id": "sec_0", "value": value}),
        (DeleteWebhookSecret, {"secret_id": "sec_0"}),
    ):
        with pytest.raises(ValidationError):
            model.model_validate(body)
        with pytest.raises(ValidationError):
            model.model_validate({**body, "endpoint_id": "trg_not_a_uuid"})
        upper = "6F1C2A52-8D3E-4B7A-9C10-2E5F4A6B7C8D"
        assert model.model_validate({**body, "endpoint_id": upper}).endpoint_id == upper.lower()


@pytest.mark.parametrize(
    "override",
    [
        {"endpoint_id": "trg_not_a_uuid"},
        {"endpoint_id": "00000000-0000-0000-0000-000000000000"},
        {"secret_id": "not-a-handle"},
        {"tenant_id": "not-a-tenant"},
        {"signature": ""},
        {"signature": base64.b64encode(b"\x00" * 65).decode()},
    ],
)
def test_verify_request_passes_what_must_answer_false_not_422(override: dict[str, object]) -> None:
    """A malformed id or a signature of any length reaches the vault, which answers it
    ``valid: false`` like a wrong signature; a 422 would be a different answer (review round 2)."""
    assert VerifyWebhookSignature.model_validate(_verify_body(**override))


def test_create_refuses_the_nil_uuid_as_an_endpoint() -> None:
    value = {"kind": "api_key", "fields": {"api_key": "x"}}
    with pytest.raises(ValidationError):
        CreateWebhookSecret.model_validate(
            {"endpoint_id": "00000000-0000-0000-0000-000000000000", "name": "n", "value": value}
        )
