---
title: In the platform
nav_order: 3
---

# In the platform

The kernel implements no module's real behaviour. For each module it has reached it carries the **contract** in
code (types and `Protocol`s), a **fake**, and the **contract-test suite**. The real module lives in
its own repository and runs the same suite. M16 (the UI shell) has no Python contract and lives in
`oaf-ui`.

## Modules it carries

Hub base: `https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/`.

| Module | Contract | In the kernel today | Real implementation |
|---|---|---|---|
| M01 Identity | [M01](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M01-identity.html) | Types, `IdentityInternalV1`, `FakeIdentity`, `M01IdentitySuite` | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M02 Tenancy | [M02](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M02-tenancy.html) | Types, `FakeTenancy`, `M02TenancySuite` | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M03 Vault | [M03](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M03-vault.html) | Types, `VaultInternalV1`, `FakeVault`, `M03VaultSuite` | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M04 Providers | [M04](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M04-providers.html) | Types, `FakeProviders`, `M04ProvidersSuite`; the `LLMProvider` interface, `FakeLLMProvider`, `M04LLMProviderSuite` and four adapters | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M05 Tools | [M05](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M05-tools.html) | Planned, phase 3 | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M06 Agents | [M06](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M06-agents.html) | Planned, phase 3 | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M07 Engines | [M07](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M07-engines.html) | Planned, phase 3 | [oaf-engines](https://openagenticframework.github.io/oaf-engines/) |
| M08 Workflows | [M08](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M08-workflows.html) | Planned, phase 4 (with the expression library) | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M09 Orchestrator | [M09](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M09-orchestrator.html) | Types, `OrchestratorInternalV1`, `FakeOrchestrator`, `M09OrchestratorSuite` (on `main`, after `v0.3.0`) | [oaf-orchestrator](https://openagenticframework.github.io/oaf-orchestrator/) |
| M10 Runner | [M10](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M10-runner.html) | Types and `RunnerInternalV1` (`proxy_fetch`) in `v0.3.0`; `FakeRunner`, `FakeBroker`, `M10BackendSuite`, `M10RunnerSuite`, `M10BrokerSuite` on `main` after it; the remote suite is planned, phase 6 | [oaf-runner](https://openagenticframework.github.io/oaf-runner/) |
| M11 Triggers | [M11](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M11-triggers.html) | Planned, phase 2 | [oaf-triggers](https://openagenticframework.github.io/oaf-triggers/) |
| M12 Outside doors | [M12](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M12-outside-doors.html) | Types, `FakeGateway`, `M12GatewaySuite` (gateway part; webhooks and MCP are phase 5) | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M13 Observability | [M13](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M13-observability.html) | Types, `ObservabilityInternalV1`, `FakeObservability`, `M13ObservabilitySuite` | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M14 Templates | [M14](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M14-templates.html) | Planned, phase 5 (with the bundle manifest) | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M15 Meta assistant | [M15](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M15-meta-assistant.html) | Planned, phase 3 | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M16 UI shell | [M16](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M16-ui-shell.html) | Not in the kernel | [oaf-ui](https://openagenticframework.github.io/oaf-ui/) |
| M17 Install and setup | [M17](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M17-install-setup.html) | Types, `FakeSetup`, `M17SetupSuite` | [oaf-api](https://openagenticframework.github.io/oaf-api/) |
| M18 Files | [M18](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M18-files.html) | Planned, phase 2 | [oaf-api](https://openagenticframework.github.io/oaf-api/) |

The shared rules every module follows are in
[rules](https://openagenticframework.github.io/OpenAgenticFramework/architecture/rules.html); the
kernel is their code.

## Who uses it, and through what

The kernel is reached only by **library import**. It calls nothing on its own: the database calls
and internal HTTP calls it makes run inside, and on behalf of, the process that imported it.

| Component | How | What it takes from the kernel |
|---|---|---|
| [oaf-api](https://openagenticframework.github.io/oaf-api/) | Library import; pinned in `[tool.uv.sources]` by a git commit (`rev`) | Shared rules, `scoped_transaction`, `oaf-migrate` (and it supplies the `bootstrap` and guard hooks), `oaf-lint`, `mount_internal` and `internal_client`, the contracts and suites of the modules it implements, the provider adapters. It also creates the `oaf.*` database functions the kernel calls. |
| [oaf-runner](https://openagenticframework.github.io/oaf-runner/) | Library import; pinned by a git commit (`rev`) | The M10 types and `RunnerInternalV1`, the M13 declaration it calls for audit, `scoped_transaction`, `mount_internal`, `internal_client`, `oaf-migrate`, `oaf-lint`, `MaskingFilter`. |
| [oaf-orchestrator](https://openagenticframework.github.io/oaf-orchestrator/), [oaf-triggers](https://openagenticframework.github.io/oaf-triggers/), [oaf-box](https://openagenticframework.github.io/oaf-box/), [oaf-engines](https://openagenticframework.github.io/oaf-engines/) | Planned dependents | They pin the kernel once their code starts. |
| Glue repository | Source of the contract text | Every type, operation, error code and test name is copied from its contracts, verbatim. A contract change goes there first. |

```mermaid
flowchart TB
  K[oaf-kernel]:::me
  subgraph images[Images in platform release v0.1.0]
    API[oaf-api 0.3.2]
    RUN[oaf-runner 0.1.0]
  end
  K -- import --> API
  K -- import --> RUN
  API -- "proxy_fetch (RunnerInternalV1)" --> RUN
  RUN -- "record_installation_audit (ObservabilityInternalV1)" --> API
  classDef me fill:#2b6cb0,color:#fff,stroke:#1a4971,stroke-width:2px
```

`dependents.yaml` lists the repositories that pin the kernel today, `oaf-api` and `oaf-runner`. Each
runs the kernel's contract tests in its own `kernel-contract.yml`, nightly and on dispatch, and the
release gate in [Releasing](RELEASING.md) asks for a green run from each before a tag.

## Place in the phase roadmap

The kernel started in phase 0 and gains a minor version as each phase adds contracts. The planned
numbers come from the platform plan; only `v0.1.0` to `v0.3.0` exist. (The plan placed the provider
adapters in `v0.4.0`; they shipped in `v0.3.0`.)

| Phase | Kernel work | Version |
|---|---|---|
| 0, Foundation | Shared rules | `v0.1.0` (tagged) |
| 1, Foundation | Database doors, migrations, lint, internal calls, suite harness, log masking | `v0.2.0` (tagged) |
| 1 | Contracts for M01, M02, M03, M04, M12, M13, M17, M10 egress; provider adapters | `v0.3.0` (tagged) |
| 1 | The rest of phase 1, including contract fan-out and pin-bump automation | Planned, `v0.4.0` |
| 2, Run engine | Run events, streams, telemetry, runner problems, M09 and M10 fakes and suites (on `main`); M11, M18 | Planned, `v0.5.0` |
| 3, Agents | M05, M06, M07, M15; package verifier, test format, edit lock, undo table | Planned, `v0.6.0` |
| 4, Workflows | M08, the expression library | Planned, `v0.7.0` and `v0.8.0` |
| 5, Outside doors | M14, bundle manifest, webhook signing, M12 phase 5 | Planned, `v0.9.0` |
| 6, Software factory | Remote-runner suite, test forge | Planned, `v0.10.0` and `v0.11.0` |

The platform's own roadmap is on the
[hub](https://openagenticframework.github.io/OpenAgenticFramework/how-it-works.html).
