# oaf-kernel — specification slice

> Section numbers below ("6.10", "8.2") refer to the platform design. The design is
> summarised in the [architecture documents](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md):
> one contract per module, plus the ADRs that decided each shape.

<!-- {% raw %} -->

This is the part of the OpenAgenticFramework design that `oaf-kernel` builds. It summarises; the
glue repository is the authority. When this file and a glue document disagree, the glue document wins
and this file is out of date: say so on the issue you are working.

Glue base URL used below: `https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/`
(shortened to `glue:` in tables).

## 1. Purpose and scope

`oaf-kernel` is a Python package (Apache-2.0), not a process. Every other Python repository pins one
tagged version of it. It holds:

- **The shared rules** of design 8.2: tenant context, errors and their `en`/`es` messages, ids, time,
  pagination, audit and event shapes, redaction, log masking, the OpenAPI tenant-name rule.
- **Database access**: the only doors to a transaction, the `oaf-migrate` runner and the `oaf-lint`
  data-access lint (ADR 0010).
- **Internal calls**: the contract declaration format and the HTTP adapter for `:9000` (ADR 0020).
- **Every module's contract**: types and `Protocol`s copied from each contract's section 2, a **fake**
  per module, and a **contract-test suite** per module that runs against the fake here and against the
  real implementation in its own repository (design 8 points 2–3; rules 12).
- **Shared libraries** the design puts here: the LLM provider interface and its four adapters
  (ADR 0001), the extension package format and the one verifier (ADR 0002, 0018), the bundle manifest
  (ADR 0018), the expression library (ADR 0003, owned by M8), the shared test format and edit-lock rule
  (design 8.1), the run-event envelope, telemetry allow-list, webhook signing reference, the undo table
  and the approval rule.
- **Kernel release machinery**: `dependents.yaml`, the tag gate, the fan-out and pin-bump workflows
  (ADR 0021 points 6–9).

**It must not:**

- run as a service, open a listener of its own, or hold any secret, key or token;
- own a database schema, table, policy, role or definer function. It **calls** `oaf.*` definers that
  `oaf-api` creates (`oaf.current_credential_kind()`, `oaf.verify_service_token(text)`), but never
  migrates them;
- implement a module's real behaviour. Fakes are in-memory and predictable; the real module lives in
  its own repository (M1–M6, M8, M12–M18 in `oaf-api`; M9 in `oaf-orchestrator`; M10 in `oaf-runner`;
  M11 in `oaf-triggers`; M7 engines in `oaf-engines`);
- change a contract on its own. Contract text lives in the glue repository's `docs/architecture/contracts/`;
  the kernel copies it. A contract change is a design change and goes through the glue repository first.

## 2. Modules and their design sections

| Kernel area | Module(s) | Design | Contract | ADRs |
|---|---|---|---|---|
| Shared rules (`context`, `errors`, `ids`, `time`, `pagination`, `audit`, `events`, `redaction`, `logmask`, `openapi_rules`) | all | [8.2](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md) | [rules.md](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/rules.md) | 0011, 0014, 0016 point 9 |
| `db/` | all | 8.5 | rules 13, 15 | 0010, 0014 |
| `internal/` | all | 8.5 | rules 14 | 0020 |
| `testing/harness.py`, `testing/plugin.py` | all | 8 points 2–3 | rules 12 | 0020 |
| `contracts/`, `fakes/`, `testing/<module>.py` | M01–M18 | 6.1–6.15 | [contracts/](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/README.md) | per contract |
| `providers/` | M4 | 6.4 | [M04 §2](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M04-providers.md#2-internal-interface) (2a `LLMProvider`) | 0001 |
| `packages/`, `approval.py` | M5 | 6.5 | [M05 §2](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M05-tools.md#2-internal-interface) | 0002, 0018 |
| `definitions.py`, `testformat.py`, `editlock.py`, `naming.py` | M6, M8 | 6.6, 6.8, 6.14, 8.1 | rules 10 | 0008 point 3 |
| `run_events.py`, `streams.py`, `runner_problems.py` | M9, M10, M12 | 6.10 | [M09 §2](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M09-orchestrator.md#2-internal-interface), [M10 §2](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M10-runner.md#2-internal-interface) | 0015 |
| `telemetry.py` | M13 | 6.13 | [M13 §2](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M13-observability.md#2-internal-interface) | 0020 point 6 |
| `workflows/`, `expressions/` | M8 | 6.8 | [M08 §2](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M08-workflows.md#2-internal-interface) | 0003 |
| `undo.py` | M15 | 6.7 | [M15 §2](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M15-meta-assistant.md#2-internal-interface) | — |
| `webhooks.py` | M12 | 6.11 | [M12 §2](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M12-outside-doors.md#2-internal-interface) | — |
| `bundles/` | M14 | 6.12 | [M14 §2](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M14-templates.md#2-internal-interface) | 0018 |
| `testing/fake_github.py`, `testing/m10_remote.py` | M5, M10 | 6.10 | M10 §2 | 0017 |
| `dependents.yaml`, workflows | release | 8.5 | rules 16 | 0021 |

The architecture's module map:
[architecture README section 4](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md).
Which process runs which module: section 1 of the same file.

## 3. Diagrams

### Where the kernel sits

The kernel is imported into every Python process. It talks to nothing at run time except through
the code of the process that imports it (the database through that process's engine, peers through
the internal adapter).

```mermaid
flowchart LR
  subgraph glue[OpenAgenticFramework glue repo]
    C[contracts/*.md]:::doc
    R[release.yaml]
  end
  K[(oaf-kernel package<br/>tagged vX.Y.Z)]
  C -- copied verbatim into --> K
  K -- pinned by tag --> API[oaf-api + oaf-auth]
  K -- pinned by tag --> ORC[oaf-orchestrator]
  K -- pinned by tag --> TRG[oaf-triggers]
  K -- pinned by tag --> RUN[oaf-runner]
  K -- pinned by tag --> BOX[oaf-box]
  K -- pinned by tag --> ENG[oaf-engines]
  R -. one kernel major per release .-> K
  API -- creates oaf.* definers the kernel calls --> DB[(Postgres)]
  K -. scoped_transaction via the importer's engine .-> DB
  classDef doc fill:#eee,stroke:#999
```

Which repositories pin the kernel today, and which join later, is `dependents.yaml` (P1-34; P2-0a adds
`oaf-orchestrator`, `oaf-triggers`, `oaf-box`).

### An internal call (ADR 0020)

```mermaid
sequenceDiagram
  participant Caller as Caller service (internal_client)
  participant Callee as Callee :9000 (mount_internal)
  participant DB as Postgres
  Caller->>Callee: POST /internal/{module}/v{major}/{op}<br/>Authorization: Service {token}<br/>OAF-On-Behalf-Of: credential hash and tenant<br/>Idempotency-Key (mutating), OAF-Deadline, traceparent
  Callee->>DB: SELECT oaf.verify_service_token(:token)
  Callee->>Callee: caller on the operation's allow-list? else 403 auth.forbidden
  Callee->>DB: scoped_transaction: set_config app.credential_hash, app.tenant_id (first statement)
  Callee->>DB: SELECT oaf.current_credential_kind()
  alt kind NULL or not in operation kinds
    Callee-->>Caller: 401 / 403 auth.credential_kind_not_accepted (handler never runs)
  else accepted
    Callee->>Callee: handler(request model)
    Callee-->>Caller: response model or error body
  end
```

### One suite, two implementations (rules 12)

```mermaid
sequenceDiagram
  participant K as oaf-kernel
  participant D as dependent repo (e.g. oaf-api)
  K->>K: testing/mXX.py defines MxxSuite (section 7 names), REAL_ONLY, DEFERRED
  K->>K: tests/contract/test_mXX_fake.py runs MxxSuite on FakeX<br/>(skips == len(REAL_ONLY), reason real_only)
  K->>K: tag vX.Y.Z (tag gate)
  D->>D: bump [tool.uv.sources] tag (pin-bump PR)
  D->>D: tests/contract/test_mXX_real.py runs the same MxxSuite<br/>in process and over HTTP, 0 skipped
```

### A kernel change reaching dependents (ADR 0021 points 6–8)

```mermaid
sequenceDiagram
  participant PR as kernel pull request
  participant F as contract-fanout.yml (P1-38)
  participant Dep as each dependent's kernel-contract.yml
  participant Tag as v* tag
  participant PB as pin-bump.yml
  PR->>F: on pull_request / merge_group / push main
  F->>F: expected = dependents.yaml at base ∪ head
  F->>Dep: workflow_dispatch(kernel_sha)
  Dep-->>F: run-name "kernel-contract {sha}", success or failure
  F->>F: pass only if len(results) == len(expected) and none pending (45 min deadline)
  Note over F: Until the Apps exist (glue issue 43), nightly runs and the manual tag gate (P1-34)
  Tag->>PB: on v* (environment pin-bump, required reviewers)
  PB->>Dep: one bump pull request per dependent (cannot merge)
```

### State the kernel defines: the edit lock (P3-0a, ADR 0008 point 3)

The kernel holds the rule as pure functions; M6 and M8 store the state in their own tables.

```mermaid
stateDiagram-v2
  [*] --> Free
  Free --> Held: decide_acquire (any builder)
  Held --> Held: decide_renew by holder (every 30 s)
  Held --> Expired: no renew for 120 s (LOCK_LEASE)
  Expired --> Held: decide_acquire (anyone)
  Held --> Held: decide_takeover (admin, caller checks role)
  Held --> Free: release by holder
  Held --> Held: decide_acquire by other user → Refuse(holder)
```

### State the kernel defines: a contract-suite test

```mermaid
stateDiagram-v2
  [*] --> Deferred: defer({name: phase}, __name__)
  Deferred --> Active: the phase's kernel task writes it
  Active --> RealOnly: listed in REAL_ONLY[suite]
  Active --> PassesOnFake
  RealOnly --> SkippedOnFake: reason exactly "real_only"
  PassesOnFake --> PassesOnReal: dependent runs the same suite
  SkippedOnFake --> PassesOnReal
```

The `pytest11` plugin fails any other skip, a `REAL_ONLY` test that ran on a fake, and a `REAL_ONLY`
name that is not a test of its suite.

## 4. Interfaces

### Produces — shared rules (kernel v0.2.0, merged)

| Module | Names |
|---|---|
| `context` | `Actor`, `TenantContext` (`credential: CredentialKind`, `credential_hash: SecretStr` excluded from `repr` and dumps, `source: AuditSource`), `CredentialKind` = `session`, `api_key`, `run`, `delegation`, `job`, `approval_link`, `file_link`; `ContextResolver`, `FakeContextResolver`, `set_context_resolver`, `current_context` (401 `auth.unauthenticated`) |
| `errors` | `ApiError`, `install_error_handler`, `error_body`, `assert_known_code`, `load_messages`, `preferred_language`, `REQUEST_ID_HEADER` = `X-Request-ID`; catalogues `messages/en.json`, `messages/es.json` |
| `ids` | `new_id(prefix)` (uuid7), `parse_id`, `to_uuid`, `from_uuid` (`request.bad_id`) |
| `time` | `utcnow`, `isoformat_z` |
| `pagination` | `Page[T]`, `PageParams`, `page_params`, `encode_cursor(position, ctx)`, `decode_cursor(raw, ctx)` (`request.bad_cursor` when malformed or naming another tenant) |
| `audit`, `events` | `AuditEntry` (`source` incl. `file_link`; `scope: "tenant" \| "installation"`), `Event`, `EVENT_TYPE_PATTERN` (`<module>.<noun>.<past_verb>`) |
| `redaction`, `logmask` | `redact`, `is_secret_key`, `REDACTED`; `MaskingFilter` with `remember(value, ttl_s=300)` |
| `openapi_rules` | `check_openapi(spec, allow)`, `is_tenant_name`, `normalise_name`, `TENANT_NAMING_OPERATIONS` (13 today, 14 after P5-0b adds `createInstallDelegation`), `check_schema_names` |
| `db` | `create_engine`, `scoped_transaction(engine, ctx)`, `scope_transaction`, `bind_credential`, `maintenance_transaction(engine)`, `no_tenant_transaction(engine)`; CLIs `oaf-migrate` (`upgrade --module --migrations`; `bootstrap` and the post-upgrade guard come from the dependent through entry-point group `oaf_kernel.migrate_hooks`) and `oaf-lint <paths>` |
| `internal` | `operation(callers, kinds, mutating, errors)`, `contract(module, major)`, `mount_internal(app, module, major, impl, protocol)`, `internal_client(protocol, base_url, token)`, headers `Authorization: Service`, `OAF-On-Behalf-Of`, `OAF-Deadline`, `Idempotency-Key`, `traceparent`, `OAF-Source` |
| `testing` | `ContractHarness` (`kind: fake \| in_process \| http`, `context`, `advance`), `ContractSuite`, `register_suite`, `REAL_ONLY`, `DEFERRED`, `defer`, `ROLE_ORDER`; `pytest11` entry point `oaf_kernel_suites` |

### Produces — contract types, fakes and suites

Each contract link opens its section 2 (*Internal interface*); sections 5 (errors), 6 (the fake) and 7 (contract tests) follow in the same file. Suite class names follow `Mxx<Name>Suite`; where the plan names the class it is given, otherwise the file.

| Module | Contract | Fake(s) | Suite(s) | Kernel task |
|---|---|---|---|---|
| M01 Identity | [M01](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M01-identity.md#2-internal-interface) | `FakeIdentity` | `M01IdentitySuite` | P1-7; P2-0f, P3-0f, P4-0c, P5-0b |
| M02 Tenancy | [M02](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M02-tenancy.md#2-internal-interface) | `FakeTenancy(identity, vault, clock)` | `testing/m02_tenancy.py` | P1-8; P2-0f, P5-0d |
| M03 Vault | [M03](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M03-vault.md#2-internal-interface) | `FakeVault` (real AES-GCM), `FakeVaultInternal` | `testing/m03_vault.py`; `M03RunnerMintSuite` (the runner's mint and revoke); `M03WatcherSecretSuite` (a watcher poll's secret) | P1-9; P2-0f, P3-0f, P6-0b |
| M04 Providers | [M04](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M04-providers.md#2-internal-interface) | `FakeLLMProvider(script)`, `FakeProviders` | `M04LLMProviderSuite`, `M04ProvidersSuite` | P1-10, P1-23; P2-0f, P3-0f |
| M05 Tools | [M05](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M05-tools.md#2-internal-interface) | `FakeTools`, `FakeToolRunner`; `testing/fake_github.py` `FakeGitHub` (slice 2 subset, with slices 3 and 4's reviewer surface) | `M05ToolsSuite`, `ToolRunnerSuite`; `M05RunnerPackagesSuite` (`FakeToolsInternal`: package mounts and the trust root); `M05WatcherConnectionSuite` (a watcher poll's connection); `M05RunnerConnectionAttentionSuite` (the broker's needs-attention mark and one refresh, oaf-kernel#246) | slice 2 S11 (k#124, v0.6.0); slices 3 and 4 S31 (k#131, v0.7.0); P3-0b; P6-0b |
| M06 Agents | [M06](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M06-agents.md#2-internal-interface) | `FakeAgents`; `FakeThreads` (slices 3 and 4 threads subset) | `M06AgentsSuite`; `M06ThreadsSuite` | slices 3 and 4 S31 (k#131, v0.7.0); P3-0c; P5-0d |
| M07 Engines | [M07](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M07-engines.md#2-internal-interface) | `FakeEngine`, `FakeEventSink`, `FakeInputSource` | `EngineConformanceSuite` | P3-0d; P6-0b |
| M08 Workflows | [M08](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M08-workflows.md#2-internal-interface) | `FakeWorkflows` (uses the real expression library) | `M08WorkflowsSuite` | P4-0a, P4-2; P5-0d |
| M09 Orchestrator | [M09](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M09-orchestrator.md#2-internal-interface) | `FakeOrchestrator` | `M09OrchestratorSuite` | P2-0b; P3-0f, P4-0b, P5-0d, P6-0b |
| M10 Runner | [M10](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M10-runner.md#2-internal-interface) | `FakeRunner`, `FakeBroker`, `FakeRemoteBackend`, `FakeRunnerGateway`, `FakeOAuthExchange` | `M10BackendSuite`, `M10BrokerSuite`, `M10RunnerSuite`, `M10RemoteSuite`, `M10OAuthExchangeSuite`, `M10SystemFreeRoutesSuite` (a system box's credential-free hosts and the caps on their routes, oaf-kernel#239), `M10ConnectionAttentionSuite` (the broker's 401 rule on a connection route, oaf-kernel#246) | P2-0c; P3-0f, P6-0b |
| M11 Triggers | [M11](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M11-triggers.md#2-internal-interface) | `FakeTriggers` | `M11TriggersSuite` | P2-0d; P3-0f, P4-0c, P5-0d, P6-0b |
| M12 Outside doors | [M12](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M12-outside-doors.md#2-internal-interface) | `FakeGateway`; `FakeOutboundWebhooks`, `FakeMcpServer` | `testing/m12_gateway.py` (gateway; phase 5 names) | P1-12; P5-0b |
| M13 Observability | [M13](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M13-observability.md#2-internal-interface) | `FakeObservability` | `testing/m13_observability.py` | P1-11; P2-0f, P3-0f, P4-0c |
| M14 Templates | [M14](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M14-templates.md#2-internal-interface) | `FakeTemplates` (real verifier, test root) | `testing/m14_templates.py` (28 names) | P5-0c |
| M15 Meta assistant | [M15](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M15-meta-assistant.md#2-internal-interface) | `FakeAssistant`, `FakeAssistantInternal` | `M15AssistantSuite` | P3-0e; P4-0c |
| M17 Install & setup | [M17](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M17-install-setup.md#2-internal-interface) | `FakeSetup` (origins `http://localhost:5173`, `http://localhost:8000`) | `testing/m17_setup.py` | P1-12; P2-0f |
| M18 Files | [M18](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M18-files.md#2-internal-interface) | `FakeFiles`, `FakeObjectStore`, `FakeFilesInternal` | `M18FilesSuite` (fake, local disk, S3-compatible); `M18FilesInternalSuite` (fake, the internal listener); `M18PackageObjectsSuite` (package objects for a run); `M18IntakeFilesSuite` (the email-intake job's attachments); `M18OrchestratorFilesSuite` (the orchestrator's run-owned item lists) | P2-0e; P3-0f, P5-0d |
| Forge (test only) | P6-0b | `FakeGitHub` | its own tests | P6-0b |

M16 (UI shell) has no Python contract here; it lives in `oaf-ui`.

**Suite convention (P1-4):** `oaf_kernel/testing/<module>.py` defines `Mxx<Name>Suite` whose methods are
the contract's section 7 test names **exactly**, a driver protocol `Mxx<Name>Harness(ContractHarness)`,
`REAL_ONLY` and `DEFERRED`. `tests/contract/test_<module>_fake.py` runs it on the fake. The dependent's
`tests/contract/test_<module>_real.py` runs it on the real implementation in process and over HTTP.
Every error code of a contract's section 5 is in both catalogues with the contract's exact text.

**Internal operations are declared here, never in the dependent (ADR 0020 point 2).** A module whose
operations are reached over the internal listener has a second `Protocol` in its own
`src/oaf_kernel/contracts/<module>.py`, declared `@contract(module=, major=)` with `@operation(...)`
on each method, one request model and one response model per operation and no `ctx` argument (the
callee derives the tenant from the forwarded credential, so no internal operation takes a tenant id
as an input). `mount_internal` and `internal_client` read that one declaration, so path, method and
models cannot drift between a listener and its callers.

A dependent therefore **never declares a contract for a real module**, and a module that finds its
contract missing stops and says so on its issue rather than shipping a local stand-in: a test-local
probe contract reads as a deliberate fixture, so it hides the gap instead of reporting it
(`oaf-api#103`'s `m99_probe` hid this one for two tickets). A probe is for exercising the adapter
itself, as `tests/internal/` does, never for standing in for a module.

Each operation **states** its caller set, credential kinds, `mutating`, error codes, `max_body_bytes`
and `returns_secret`; none is left to a default, because a default nobody chose is how a
secret-returning operation ends up marked as not returning one.
`tests/internal/test_module_contracts.py` asserts each field per operation against the contract
tables, and reads the declaration's own source to require all six, which no assertion over the
resulting `OperationSpec` can do. Two things about those fields are easy to get wrong:

- `callers` holds the **bare** service identity of ADR 0020 point 3 — the compose service name, which
  is what `oaf.service_identities.service` stores (`auth`, `worker`, `runner`, `orchestrator`,
  `triggers`). Contract prose saying `oaf-auth` means `auth`; the prefixed spelling is a silent 403
  at integration time. `oaf-api`'s own in-process calls are not callers at all.
- Secrets and byte strings cross the wire as **base64 text**. The adapter reveals a secret to its raw
  value before serialising, so a `SecretBytes` field is encoded as UTF-8 — and a key, seed or sealed
  blob is arbitrary bytes, which nothing guarantees are valid UTF-8. A value that is not raises
  `UnicodeDecodeError`; one that happens to be valid crosses unharmed. That is the worse failure,
  because whether it fires depends on the key: an ASCII fixture passes and production raises
  (`oaf-kernel#63`). A sealed blob is `Base64Bytes`; a secret on a `returns_secret` operation is a
  `SecretStr` holding base64. The in-process Protocols keep the contract's own `SecretBytes`.

Declared today: `IdentityInternalV1` (`m01`: `list_members_with_role`, and for the thin slice
`authorize`, `record_run_scope`, `revoke_run_credential`, `issue_broker_token`, `bind_broker_token`,
`revoke_broker_tokens`, `resolve_broker_token`, `is_credential_live`), `VaultInternalV1` (`m03`:
`create_tenant_key_for_signup`, `read_installation_secret`, `seal_installation_value`,
`open_installation_value`, `installation_scan_version`, `report_sealed_values` (owner fixed to
`m01`, oaf-kernel#142), `credential_for_broker_provider`, `credential_for_broker`, and for
the broker's phase 2 (oaf-runner#4) `injection_for_run` and `revoke_minted_for_run`, and for
`start_box` (oaf-kernel#185) `mint_for_run` and `revoke_minted` (caller `runner`, kind `run`, the
caller's own run only), and for
`triggers` (oaf-api#429) `create_webhook_secret`, `replace_webhook_secret`, `delete_webhook_secret`
and `verify_webhook_signature`, and `use_secret`, caller `triggers`, kind `job`: a connector
watcher's poll reads the secret of the connection its watcher names, and no other, oaf-kernel#224),
`ProvidersInternalV1` (`m04`: `get_provider_route`, `record_usage`, `get_run_spend`, and for the
broker's spend limit (oaf-kernel#187) `get_prices`, caller `runner`, kind `run`, the tenant's own
provider), `ToolsInternalV1` (`m05`:
`get_connection`, `route_specs`, and for `start_box` (oaf-kernel#185) `package_mounts` of the
caller run's own pins, with certificates, and `get_trust_policy` with no credential, and for the
broker (oaf-kernel#192) `mcp_server_route`, caller `runner`, kind `run`, a server the run's own
version pins, its registered endpoint and the R29 injection; `credential_for_broker` takes
`mcp_server_id` for that route's secret, and `get_watcher_connection`, caller `triggers`, kind
`job`: the same poll's read of that one connection, oaf-kernel#224; both admit only a `job` bound to
a watcher poll, from the binding and never the request),
`RunnerInternalV1` (`m10`:
`proxy_fetch` — route kind `key_test` from `api` under `session` or `api_key`, `watcher` from
`triggers` under `job`, and `oauth`, the token refresh, from `api` under `job` (POST only, no
redirect, oaf-kernel#187), as `FETCH_ROUTE_OWNERS` and `NO_REDIRECT_ROUTE_KINDS` state — `start_box`, `stop_box`, `snapshot_workspace`, and `oauth_exchange` from `api` with no credential,
ruling R28, oaf-kernel#185) and
`ObservabilityInternalV1` (`m13`: `record_audit`, `record_installation_audit`,
`email_delivery_configured`, `send_email`, `send_untenanted_email`, and `telemetry_settings` for
`orchestrator`, `runner` and `triggers` at start, oaf-kernel#152), and `FilesInternalV1` (`m18`:
`create_run_file`, `get_file`, `issue_download_link` — callers `runner` and `orchestrator`, kind
`run`, files of the caller's own run only; the bytes go through M18's upload and download links,
oaf-kernel#181, and for the orchestrator a step output list over the run's
`item_reference_threshold_mb`, carried as an `ItemsRef` rather than inline, oaf-kernel#221; and
`get_installation_object_for_run`, chunks of an object of a package the caller's run pins,
oaf-kernel#185; and `store_file`, caller `triggers`, kind `job`: the email-intake job's attachment,
at most 25 MiB, as a file of the email trigger whose firing the credential is bound to,
oaf-kernel#213), and `AssistantInternalV1` (`m15`: `get_assistant_definition` — caller
`orchestrator` alone, kind `run`, that assistant run's own definition only, with the provider
recorded in the run's scope at start; oaf-kernel#238).

- The three email operations are the M13 contract's 2026-11-02 amendment, which split one row into
  three so that each could declare a single credential-kind rule: `send_email` is tenant-scoped and
  takes any kind, while `send_untenanted_email` and `email_delivery_configured` take none and are
  refused a forwarded credential. Each sender takes **one** subset of `EmailTemplate`
  (`TenantedEmailTemplate` or `UntenantedEmailTemplate`); the full alias is derived from those two
  and is a parameter type on nothing, because a sender taking it would be the contradiction the
  split removed.

### Produces — shared libraries

| Module | Names | Task |
|---|---|---|
| `providers/` | `LLMProvider` (`chat`, `stream_chat`, `structured`, `embed`, `list_models`), neutral `Message` with opaque parts tagged `(provider, model)`, `ChatRequest`, `ChatResponse`, `StreamEvent`, …; `OpenAIChatAdapter`, `AnthropicMessagesAdapter`, `BedrockConverseAdapter`, `GeminiAdapter`, `adapter_for(protocol, base_url, credential)` | P1-10, P1-23 |
| `run_events.py` | `RunEvent(Event)` + `run_id`, `seq ≥ 1`, `epoch ≥ 1`; `EventCursor`, `format_cursor` (`"<epoch>.<seq>"`), `parse_cursor` (`run.event_cursor_invalid`, 400) | P2-0a |
| `streams.py` | `TokenStreamGuard` (moved from `oaf-api`), `sse_frame`, `SSE_HEADERS` | P2-0a |
| `telemetry.py` | `setup_telemetry`, `ALLOWED_ATTRIBUTES`, `METRIC_NAMES`, dropping span processor (`oaf.telemetry.dropped_attributes`) | P2-0a |
| `runner_problems.py` | `RunnerProblemCode` (10 codes), keys `runner.problem.<code>` | P2-0a |
| `definitions.py` | `DefinitionVersionRef`, `ToolPin`, `PinnedRef` | P3-0a |
| `testformat.py` | `TestCase`, `Assertion` (`ExactFields`, `Contains`, `MatchesSchema`, `ReviewerJudges`), `evaluate`, `validate_assertion`, reason keys `testformat.*` | P3-0a |
| `editlock.py` | `LOCK_LEASE`, `LOCK_RENEW_EVERY`, `LockState`, `decide_acquire`, `decide_renew`, `decide_takeover`, `is_expired` | P3-0a |
| `naming.py` | `mcp_tool_name(agent_name, agent_id)` | P3-0a |
| `approval.py` | `approval_required(tool, use, run_read_untrusted)` (the real function; fakes use it) | P3-0b |
| `packages/` | `identity_digest`, `ExtensionManifest`, `safe_extract`, `verify_package` (the one verifier) | P3-0b |
| `undo.py` | `UNDO_TABLE`, `derive_reversal` | P3-0e |
| `workflows/` | `graph.validate`, `node_kinds.CATALOGUE_V1` (30 kinds, version 1) | P4-0a |
| `expressions/` | `CelExpressionLibrary` (`parse`, `check`, `evaluate`, `render`, `parse_mapping_value`, `language_version`), `DEFAULT_BOUNDS`, `scope_shape_from_items`, `golden.load()` | P4-2 |
| `webhooks.py` | `sign_payload`, `verify_payload` (reference for both SDKs) | P5-0b |
| `bundles/` | `BundleManifest`, `load_manifest`, `bundle_identity`, `upgrade_manifest`, `safe_extract`, `check_contents`, `verify_bundle` | P5-0c |
| `db/lint.py`, `db/migrate.py` | `oaf-migrate lint --expand-only <from_revision>` | P6-4d |

### Consumes

| What | From | Used by |
|---|---|---|
| `oaf.verify_service_token(text)`, `oaf.current_credential_kind()` | definers created by `oaf-api` (P1-5, P1-21a) | `internal.identity`, `db.scope` |
| `oaf_kernel.migrate_hooks` entry points `bootstrap`, `guard` | each dependent (`oaf-api` today) | `oaf-migrate` |
| Contract text (sections 2, 5, 6, 7) | glue `docs/architecture/contracts/` | every contract task |
| CEL implementation (chosen by P4-2a among `cel-python`, `common-expression-language`, `cel-expr-python`), `google-re2`, `jsonschema`, OpenTelemetry SDK | third-party packages | P4-2, P3-0a, P2-0a |
| Vendor SDKs (optional extras `openai`, `anthropic`, `boto3`, `google-genai`) | third-party packages | P1-23 |
| The dispatch-only and pin-bump GitHub Apps | owner action [glue#43](https://github.com/OpenAgenticFramework/OpenAgenticFramework/issues/43) | P1-38 |
| Each dependent's `kernel-contract.yml` | `oaf-api` (P1-35), `oaf-runner` (P1-36), later dependents | P1-34 tag gate, P1-38 |

## 5. Data it owns, and security rules

**Owns no runtime data.** No schema, table, policy, role or definer. It owns files: the message
catalogues `messages/{en,es}.json`, golden sets (expressions, packages, bundles), the node-kind
catalogue, the engine descriptor fixture `tests/fixtures/engines.test.json`, and `dependents.yaml`.

**Security rules the kernel enforces for everyone:**

- **Tenant from the credential.** `scoped_transaction` sets `app.credential_hash` and `app.tenant_id` as
  the first statement, then reads `oaf.current_credential_kind()` and refuses NULL with 401
  `auth.unauthenticated` before any data query. Nothing else may call `set_config('app.` or a bare
  `.begin()`; `oaf-lint` fails on it and on SQL naming another module's schema.
- **No tenant id as input.** `check_openapi` treats any name whose normalised form contains `tenant`, or
  equals `buyerid` or `workspaceid`, as a tenant name in parameters and request bodies at any depth.
  Only `TENANT_NAMING_OPERATIONS` may carry one
  ([allowlist](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/README.md#tenant-naming-operationid-allowlist)).
- **Credential hash is a secret.** `TenantContext.credential_hash` is a `SecretStr`, never in `repr` or a
  dump. `OAF-On-Behalf-Of` carries `<hash>;<tenant>` only, never the bearer value, and the adapter
  `remember`s it in `MaskingFilter` for the request's life. It is never a trace attribute
  (`ALLOWED_ATTRIBUTES` drops everything else).
- **No secret logged, returned or stored.** `redact` on audit `before`/`after`; `MaskingFilter` masks
  remembered values in plain, base64 and hex in `msg`, `args`, `exc_info`, `stack_info`.
- **A pagination cursor is bound to the tenant**: one naming another tenant is `request.bad_cursor`.
- **Internal calls** check the service token, the caller allow-list and the credential kind **before**
  the handler runs; mutating operations need `Idempotency-Key`; no-tenant operations refuse a forwarded
  credential.
- **One verifier** for extension packages and bundles, with `payloadType` pinned per use, so a bundle
  signature can never verify as a package and the reverse.
- **Expressions** see only JSON values; no host, environment or attribute access.
- **Tests use planted values** (`sk-PLANTED-…`), never real keys. Live provider tests are behind the
  `live` marker, off by default.
- **The kernel repository holds no key.** Dependents read it with the read-only deploy key secret
  `OAF_KERNEL_DEPLOY_KEY`; images use the BuildKit SSH mount and never copy a key.

## 6. Non-functional requirements (exact numbers)

| Area | Value | Source |
|---|---|---|
| Python | 3.12; uv (images pin 0.12.19) | P1 Global Constraints |
| Pagination | default 50, max 200, cursor ≤ 4,096 chars | `pagination.py` |
| Log masking | TTL 300 s, ≤ 10,000 remembered values; 2,000 values sharing a prefix scan a 1 MB message in < 200 ms | P1-2, ADR 0016 point 9 |
| Internal headers | each ≤ 1,024 bytes, visible ASCII | `internal/identity.py` |
| Migrations | `lock_timeout = 5s` per migration; advisory lock `hashtext('oaf-migrate:<module>')`, wait 300 s; drops leftover `oaf_dryrun_*` | ADR 0010 point 5 |
| Stream guard | revocation re-check every 5 s | P2-0a, P1 Global Constraints |
| Provider adapters | 3 attempts on transport errors and provider 429/5xx, then `llm.provider_unavailable` / `llm.rate_limited`; streams always request usage; one structured-output repair turn | P1-23, ADR 0001 points 4, 6 |
| Edit lock | lease 120 s, renew every 30 s | P3-0a |
| MCP tool name | slug ≤ 48 chars + `_` + last 6 hex; `^[a-z][a-z0-9_]{0,63}$` | P3-0a |
| Expressions | length 4,096; depth 32; cost 100,000; wall 100 ms; strings 1 MiB; lists 10,000; worker pool of 4 per process if P4-2a picks it | P4-2, P4 Gaps G3 |
| Webhook signing | tolerance 300 s; retry delays 30 s, 2 min, 10 min, 30 min, 1 h, 3 h, 6 h, 12 h | P5-0b |
| Fake forge | App JWT `exp − iat ≤ 600`; token life 3,600 s | P6-0b |
| Fan-out | 45-minute deadline and an iteration cap; nightly fallback 02:30 UTC in dependents | ADR 0021 points 6–7, P1-35 |
| Fake defaults | delegation 15 min, support grant ≤ 24 h, buyer key 90 days (admin), link 15 min | P1-8, P2-0e |

## 7. Decisions that bind it

- [ADR 0001](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0001-llm-provider-layer.md) — thin own provider interface and four adapters in the kernel; no fallback inside the layer; conditional on `google-genai` through a broker route (P1-23).
- [ADR 0002](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0002-extension-package-format.md) — signed package, identity = content digest, detached signature.
- [ADR 0003](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0003-expression-language.md) — CEL with `{{ … }}` holes, no `now()`; conditional on a Python implementation passing conformance and golden checks (P4-2a).
- [ADR 0006](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0006-object-storage.md) — one `ObjectStore` interface and its fake live in the kernel; only M18 holds an adapter.
- [ADR 0008](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0008-canvas-library.md) point 3 — edit lock by polling; the rule is the kernel's.
- [ADR 0010](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0010-database-access-and-migrations.md) — `scoped_transaction` is the only door; one schema per module; `oaf-migrate`; expand-only rule (point 9).
- [ADR 0011](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0011-generated-api-client.md) — OpenAPI schema naming rule (`check_schema_names`).
- [ADR 0014](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0014-tenant-isolation.md) — tenant derived by the database from the credential; the seven credential kinds.
- [ADR 0015](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0015-queue-and-event-transport.md) — run events written in the state transaction; the envelope is `RunEvent`.
- [ADR 0016](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0016-vault-scheme.md) point 9 — the keyed-hash, expiring log filter.
- [ADR 0018](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0018-bundle-manifest-and-signing.md) — one verifier, DSSE, pinned `payloadType`, bundle manifest v1.
- [ADR 0020](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0020-internal-service-calls.md) — HTTP/JSON on `:9000`, typed by kernel contracts; point 5 TLS (P6-4e if needed).
- [ADR 0021](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/adr/0021-release-manifest-and-cross-repo-ci.md) — one kernel major per release; fan-out; nightly fallback and tag gate; pin bumps by people.
- [Rulings](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/rulings.md): **L8** redaction beyond the key set; **L9** async resolver, aware UTC times; **L24** provider adapters live in the kernel; **L40** credential-kind names; **L41** uuid7 ids, prefixed at boundaries; **L14** fan-out deferred to ADR 0021; **R5** audit `source` on the context; phase 1 Ruling 5: log masking lives in `oaf_kernel.logmask`.
- Contract amendments **C23** (credential literal, audit source, installation scope) and **C24** (tenant-name rule and the allowlist) — applied in kernel 0.2.0.
- Plan rulings: P2 Gaps G1 (`node_id`/`step_id` stay in `payload`); P3 Gaps 1 (edit-lock lifetime) and 27 (kernel version numbers: v0.4.0 end of phase 1, v0.5.0 phase 2, v0.6.0 phase 3, v0.7.0/v0.8.0 phase 4, v0.9.0 phase 5, v0.10.0/v0.11.0 phase 6, v0.12.0 if P6-4e runs); P4 Gaps G3 (expression bounds) and G19 (implementation and wall-clock bound decided by P4-2a).

## 8. Open questions that touch this repository

- **`google-genai` base-URL override** (M04 OQ 7, ADR 0001 *What this does not settle*). P1-23 measures it.
  If it fails, Gemini is refused with `provider.kind_unsupported` until an adapter passes; tell the coordinator.
- **CEL implementation and the wall-clock bound** (ADR 0003 condition; M08 OQ 1, 2). Decided by P4-2a
  ([`measurements/cel_candidates/RESULTS.md`](../measurements/cel_candidates/RESULTS.md)):
  `cel-expr-python==0.1.4` in a killable worker pool, `default()` written by the panel as the optional
  form; the conditions there bind P4-2.
- **Fan-out Apps** (ADR 0021 point 10; owner action glue#43). Until installed, the manual tag gate of P1-34
  and the nightly runs are the only check that a kernel change does not break a dependent.
- **Where `node_id` lives** (P2 Gaps G1): in `payload` for now; if wrong, a later kernel minor moves it to
  the envelope and every reader changes one accessor.
- **TLS on internal calls** (ADR 0020 point 5): only if P6-4c's encryption check fails, P6-4e changes the
  adapter; it is a design change reviewed before code.
- **M18 fake module path**: the M18 contract says `oaf_kernel.fakes.m18`; the plans say
  `fakes/m18_files.py`. Follow the plan's per-module file names and raise it on P2-0e if the contract text
  is not corrected first.
- **rules.md *Gaps* are stale** (overview gaps G23): gaps 2–5, 7–9 and 11 are closed by kernel v0.2.0 but
  still listed as open in the glue repository.
<!-- {% endraw %} -->
