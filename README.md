# oaf-kernel

`oaf-kernel` is the shared Python library of
[OpenAgenticFramework](https://openagenticframework.github.io/OpenAgenticFramework/): the platform's
shared rules (tenant context, errors and `en`/`es` messages, ids, pagination, audit, redaction, log
masking), the only doors to a database transaction, the `oaf-migrate` runner and `oaf-lint`, the
internal-call adapter, and module contracts as code (types, an in-memory fake and a contract-test
suite; nine modules today, the rest planned). It is not a service and ships no image; each Python service pins one version.

## Where it fits

```mermaid
flowchart LR
  GLUE[Glue repository<br/>contract text] -- copied verbatim --> K[oaf-kernel<br/>library]
  K -- imported by --> API[oaf-api]
  K -- imported by --> RUN[oaf-runner]
  K -- imported by --> MORE[oaf-orchestrator, oaf-triggers,<br/>oaf-box, oaf-engines]
```

## Status

The kernel provides shared contracts, fakes, conformance suites, provider adapters, database
helpers, package verification and expression evaluation. Components depend on it as a Python
library. The platform release manifest records the kernel used by each image.

**Testing the platform?** This library is built into the platform's images; you do not install it yourself. Install the whole platform from a
release with the [install guide](https://openagenticframework.github.io/OpenAgenticFramework/operations/install.html), and report problems on the
[main repository](https://github.com/OpenAgenticFramework/OpenAgenticFramework/issues) if you are not sure which component is at fault.

## Quick start

```bash
uv sync --frozen
uv run pytest -q
uv run ruff check . && uv run mypy src
```

## Documentation

- This component: <https://openagenticframework.github.io/oaf-kernel/>
- The platform: <https://openagenticframework.github.io/OpenAgenticFramework/>

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. Copyright (c) 2026 AInvirion LLC.
