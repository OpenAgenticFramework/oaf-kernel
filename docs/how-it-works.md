---
title: How it works
nav_order: 2
---

# How it works

`oaf-kernel` has no process of its own. Its entry points are the Python package `oaf_kernel`, two
console scripts and one pytest plugin, all declared in `pyproject.toml`:

| Entry point | What it is |
|---|---|
| `import oaf_kernel` | The library every dependent imports. |
| `oaf-migrate` | Applies one module's Alembic migrations (`oaf-migrate upgrade --module <m> --migrations <package>`). The `bootstrap` step and the post-upgrade guard come from the dependent through the entry-point group `oaf_kernel.migrate_hooks`; today `oaf-api` supplies them. |
| `oaf-lint <paths>` | The data-access lint: fails on any transaction opened outside the kernel's doors and on SQL that names another module's schema. |
| pytest plugin `oaf_kernel_suites` | Loaded automatically wherever the kernel is installed. It audits every contract-suite run (see below). |

## Packages

| Package or module | Holds |
|---|---|
| `context` | `TenantContext` (tenant, actor, credential kind, credential hash as a `SecretStr`, audit source), the seven credential kinds, `current_context`. |
| `errors`, `messages/en.json`, `messages/es.json` | `ApiError`, the one error-body shape, the FastAPI error handler, and every error code in English and Spanish (222 codes in each catalogue today). |
| `ids`, `time` | Prefixed uuid7 ids (`new_id("ten")`, `parse_id`, `to_uuid`, `from_uuid`); aware UTC time. |
| `pagination` | `Page[T]`, page parameters (default 50, maximum 200) and cursors that are bound to the tenant that asked. |
| `audit`, `events`, `run_events` | `AuditEntry`, `Event` and the run-event envelope `RunEvent` with its `"<epoch>.<seq>"` cursor. |
| `redaction`, `logmask` | `redact` for audit `before`/`after`; `MaskingFilter`, a logging filter that masks remembered secret values in plain, base64 and hex. |
| `openapi_rules` | `check_openapi`: no tenant id in any parameter or request body, except for the operations on the allowlist. |
| `db/` | `create_engine`, the transaction doors (`scoped_transaction` and its relatives), `oaf-migrate` and `oaf-lint`. |
| `internal/` | The `@contract`/`@operation` declaration, `mount_internal` (server side), `internal_client` (caller side), the service-identity headers and idempotency. |
| `contracts/` | One file per module: the types and `Protocol`s from the module contract's section 2. Built today: M01, M02, M03, M04, M09, M10, M12, M13, M17. |
| `fakes/` | One in-memory fake per module, plus `FakeClock`. Built today: `FakeIdentity`, `FakeTenancy`, `FakeVault`, `FakeProviders`, `FakeOrchestrator`, `FakeRunner`, `FakeBroker`, `FakeGateway`, `FakeObservability`, `FakeSetup`. |
| `testing/` | The suite harness (`ContractSuite`, `ContractHarness`, `REAL_ONLY`, `DEFERRED`), the pytest plugin, and one suite per module: `M01IdentitySuite`, `M02TenancySuite`, `M03VaultSuite`, `M04LLMProviderSuite`, `M04ProvidersSuite`, `M09OrchestratorSuite`, `M10BackendSuite`, `M10RunnerSuite`, `M10BrokerSuite`, `M12GatewaySuite`, `M13ObservabilitySuite`, `M17SetupSuite`. |
| `providers/` | The LLM provider interface (`chat`, `stream_chat`, `structured`, `embed`, `list_models`), neutral message types, `FakeLLMProvider`, and four adapters: OpenAI chat, Anthropic messages, Bedrock Converse, Gemini. `adapter_for(protocol, base_url, credential)` picks one. Vendor SDKs are optional extras (`openai`, `anthropic`, `boto3`, `google-genai`, or `providers` for all four). |
| `streams`, `telemetry`, `runner_problems` | The token stream guard and SSE framing; `setup_telemetry` with an attribute allow-list that drops anything else; the eleven runner problem codes. These are on `main` after `v0.3.0`. |

## The one door to the database

A dependent never opens a bare transaction. It opens one through `scoped_transaction(engine, ctx)`.
Its first statement sets the credential hash and the tenant from `ctx`; the database then accepts
the transaction only if that credential is live in that tenant, so a tenant id with no matching
credential is refused before any data query. `ctx` itself is built from the caller's credential,
never from a request field.

```mermaid
sequenceDiagram
  participant S as Service code (in oaf-api, oaf-runner)
  participant K as oaf_kernel.db.scoped_transaction
  participant DB as Postgres
  S->>K: scoped_transaction(engine, ctx)
  K->>DB: BEGIN
  K->>DB: set_config app.credential_hash, app.tenant_id (first statement)
  K->>DB: SELECT oaf.current_credential_kind()
  alt NULL (unknown, expired or revoked credential)
    K-->>S: 401 auth.unauthenticated, before any data query
  else a credential kind
    K-->>S: connection, scoped by row-level security
    S->>DB: queries
    K->>DB: COMMIT
  end
```

`maintenance_transaction` and `no_tenant_transaction` are the two other doors, for installation
maintenance and for work with no tenant. `oaf-lint` fails on any `set_config('app.` or bare
`.begin()` outside the kernel. The `oaf.*` functions are created and migrated by `oaf-api`; the
kernel only calls them.

## An internal call

One service calls another over HTTP/JSON on the callee's internal listener (`:9000`). The
operation is declared **once**, in the kernel's `contracts/`, as a `Protocol` decorated with
`@contract(module=, major=)` and one `@operation(...)` per method. Each operation states its
callers, credential kinds, whether it mutates, its error codes, its body limit and whether it carries
a secret. `mount_internal` and `internal_client` both read that one declaration, so the path, the
method and the models cannot drift between a callee and its callers.

Declared today: `IdentityInternalV1` (M01), `VaultInternalV1` (M03), `ProvidersInternalV1` (M04,
`get_provider_route`), `OrchestratorInternalV1` (M09), `RunnerInternalV1` (M10, `proxy_fetch`,
`start_box`, `stop_box`, `snapshot_workspace`) and `ObservabilityInternalV1` (M13).

```mermaid
sequenceDiagram
  participant C as Caller (internal_client)
  participant L as Callee :9000 (mount_internal)
  participant DB as Postgres
  C->>L: POST /internal/{module}/v{major}/{op}<br/>Authorization: Service {token}<br/>OAF-On-Behalf-Of: credential hash and tenant<br/>Idempotency-Key (mutating), OAF-Deadline, traceparent
  L->>DB: SELECT oaf.verify_service_token(token)
  L->>L: caller on the operation's allow-list? else 403 auth.forbidden
  L->>DB: scoped_transaction with the forwarded credential
  L->>DB: SELECT oaf.current_credential_kind()
  alt kind not accepted by the operation
    L-->>C: 401 or 403, the handler never runs
  else accepted
    L->>L: handler(request model)
    L-->>C: response model or error body
  end
```

The forwarded credential is a hash, never the bearer value, and the adapter keeps it in the
`MaskingFilter` for the life of the request so it cannot reach a log.

## One suite, two implementations

Every module contract ends with a list of named tests (its section 7). The kernel turns that list
into a suite class whose methods carry those names exactly. The same class runs twice: here against
the fake, and in the module's own repository against the real implementation, in process and over
HTTP.

```mermaid
flowchart LR
  T[Contract section 7<br/>test names] --> S[testing/mXX_*.py<br/>MxxSuite]
  S --> F[tests/contract/test_mXX_fake.py<br/>runs on the fake here]
  S --> R[dependent's contract tests<br/>run on the real module]
  F --> P{pytest plugin}
  R --> P
  P -- any skip other than real_only on a fake --> FAIL[run fails]
```

- A test that only a real database or process can show is listed in `REAL_ONLY` and is the only
  test allowed to skip on a fake, with the reason `real_only`.
- A test whose phase has not come yet is registered with `defer({name: phase}, __name__)`.
  `DEFERRED` is keyed by the declaring module, not by the bare name: a dependent contract cites its
  definer's test by the same name, so one contract's deferral must not bind another's suite.
- The plugin fails any other skip, a `REAL_ONLY` test that ran on a fake, and a `REAL_ONLY` name
  that is not a test of its suite. A suite cannot go green by skipping.

Fakes are in memory and predictable, follow the contract's section 6, and never invent behaviour the
contract does not state.

## Data it owns

**No runtime data.** The kernel creates no schema, table, policy, role or database function. It owns
files only: the two message catalogues, the recorded provider replies its adapter tests replay, and
`dependents.yaml`, the list of repositories that pin it.

## Security boundaries it enforces for every service

- **Tenant bound to the credential.** `scoped_transaction` is the only door; the database refuses
  the transaction unless the credential is live in the tenant it names.
- **No tenant id as input.** `check_openapi` refuses any parameter or request-body name that reads as
  a tenant id, at any depth, outside the allowlisted operations.
- **The credential hash is a secret.** It is a `SecretStr`, absent from `repr` and dumps, carried as
  a hash on internal calls, masked in logs, and dropped from traces by the telemetry allow-list.
- **No secret logged or returned.** `redact` on audit entries; `MaskingFilter` on log records.
- **Cursors are bound to a tenant.** A cursor naming another tenant is refused as
  `request.bad_cursor`.
- **Internal calls are checked before the handler runs:** service token, caller allow-list and
  credential kind. Mutating operations need an `Idempotency-Key`.
- **Tests use planted values.** Live provider tests reach real providers only behind the `live`
  marker, which is off by default.

## Exact interfaces

The contracts are the authority; the kernel copies them:

- [Shared rules](https://openagenticframework.github.io/OpenAgenticFramework/architecture/rules.html)
  and [rulings](https://openagenticframework.github.io/OpenAgenticFramework/architecture/rulings.html)
- [ADR 0010, database access and migrations](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0010-database-access-and-migrations.html)
- [ADR 0014, tenant isolation](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0014-tenant-isolation.html)
- [ADR 0020, internal service calls](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0020-internal-service-calls.html)
- [ADR 0001, LLM provider layer](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0001-llm-provider-layer.html)
- [ADR 0021, release manifest and cross-repository CI](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0021-release-manifest-and-cross-repo-ci.html)
- The module contracts are listed on [In the platform](platform.md).
