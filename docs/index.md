---
title: Home
nav_order: 1
---

# oaf-kernel

`oaf-kernel` is the shared Python package of
[OpenAgenticFramework](https://openagenticframework.github.io/OpenAgenticFramework/). It is a
library, not a service: it opens no listener, holds no secret and owns no database table. Every
other Python repository of the platform installs one pinned version of it and gets the same answers
to the questions every module has to answer the same way:

- **Shared rules.** The tenant context, the error body and its `en`/`es` messages, prefixed ids,
  UTC time, pagination cursors bound to a tenant, audit and event shapes, secret redaction, log
  masking and the OpenAPI rule that keeps tenant ids out of request inputs.
- **Database access.** The only doors to a database transaction, the `oaf-migrate` runner and the
  `oaf-lint` data-access lint.
- **Internal calls.** The declaration format for operations one service calls on another, and the
  HTTP adapter that serves and calls them on the internal listener (`:9000`).
- **Module contracts.** For each module it has reached (today M01 to M04, M09, M10, M12, M13 and
  M17; the rest are planned): its types and `Protocol`s, an in-memory **fake**, and a
  **contract-test suite**. The suite runs against the fake here and against the real
  implementation in the module's own repository, so both are held to the same text.
- **Shared libraries.** The LLM provider interface and its four adapters, and the run-event,
  stream, telemetry and runner-problem definitions.

## Where it sits

The kernel is imported into each Python process. At run time it talks to nothing on its own: it
reaches the database through the importing process's engine, and other services through the
importing process's internal client.

```mermaid
flowchart LR
  GLUE[Glue repository<br/>contract text M01-M18]
  K[oaf-kernel<br/>library, pinned by commit]:::me
  API[oaf-api<br/>image]
  RUN[oaf-runner<br/>image]
  LATER[oaf-orchestrator, oaf-triggers,<br/>oaf-box, oaf-engines<br/>planned dependents]
  DB[(Postgres)]
  GLUE -- copied verbatim --> K
  K -- imported by --> API
  K -- imported by --> RUN
  K -. will be imported by .-> LATER
  API -- creates the oaf.* functions the kernel calls --> DB
  K -. scoped_transaction through the importer's engine .-> DB
  classDef me fill:#2b6cb0,color:#fff,stroke:#1a4971,stroke-width:2px
```

## Status

The kernel provides shared contracts, fakes, conformance suites, provider adapters, database
helpers, package verification and expression evaluation. Components depend on it as a Python
library. The platform release manifest records the kernel used by each image.

## Where to go next

- [How it works](how-it-works.md): the packages, the transaction door, the internal-call adapter
  and the contract suites.
- [In the platform](platform.md): which modules it carries, who imports it, and the phase roadmap.
- [Development](development.md): layout, set-up, tests, lint and how a kernel release is cut.
- [Releasing](RELEASING.md): the tag gate a kernel release passes through.
- [Specification](SPEC.md): this repository's slice of the design.
- The platform: [overview](https://openagenticframework.github.io/OpenAgenticFramework/),
  [how the platform works](https://openagenticframework.github.io/OpenAgenticFramework/how-it-works.html),
  [all components](https://openagenticframework.github.io/OpenAgenticFramework/components.html),
  [shared rules](https://openagenticframework.github.io/OpenAgenticFramework/architecture/rules.html).
