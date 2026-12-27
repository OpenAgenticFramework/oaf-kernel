---
title: Development
nav_order: 4
---

# Development

## Layout

```text
src/oaf_kernel/
  context.py errors.py ids.py time.py     tenant context, error shape, prefixed uuid7 ids, UTC time
  pagination.py audit.py events.py        Page[T] and tenant-bound cursors; AuditEntry; Event
  run_events.py streams.py                run-event envelope and cursor; stream guard and SSE framing
  telemetry.py runner_problems.py         telemetry allow-list; the eleven runner problem codes
  redaction.py logmask.py                 secret-key redaction; MaskingFilter
  openapi_rules.py                        check_openapi and the tenant-name allowlist
  messages/{en,es}.json                   every error code, in both languages
  db/                                     engine, scope (the transaction doors), migrate (oaf-migrate), lint (oaf-lint)
  internal/                               contract declaration, HTTP adapter, service identity, idempotency
  contracts/                              one file per module: types and Protocols
  fakes/                                  one in-memory fake per module, and FakeClock
  testing/                                suite harness, pytest plugin, one suite per module
  providers/                              LLMProvider, FakeLLMProvider, four adapters, adapter_for
tests/
  contract/                               each suite run against its fake
  db/                                     tests that need Postgres
  internal/ providers/ testing/           adapter, provider and harness tests
dependents.yaml                           repositories that pin the kernel
docs/RELEASING.md                         the tag gate
.github/workflows/test.yml                lint, format, types, oaf-lint, pytest with a postgres:16 service
```

## Set up

Python 3.12 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --frozen
```

## Lint, format and types

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src            # strict
uv run oaf-lint src        # the data-access lint, on the kernel's own code
```

## Test

```bash
uv run pytest -q                       # everything that needs no database
uv run pytest tests/contract -q        # every contract suite against its fake
uv run pytest --collect-only -q        # reconcile a pass/skip count against this
```

The database tests need a Postgres 16. A disposable one:

```bash
docker run -d --name oaf-probe-pg -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:16
OAF_TEST_DATABASE_URL=postgresql://postgres:postgres@localhost:5432/postgres CI=true uv run pytest -q
docker rm -f oaf-probe-pg
```

With `CI=true` and no database the database tests fail rather than skip, so a green run means they
ran. Live provider tests reach real providers with real keys and cost money; they are deselected
unless asked for by name:

```bash
uv run pytest -m live
```

CI (`.github/workflows/test.yml`) runs the schema test of `dependents.yaml`, then lint, format,
types, `oaf-lint` and the whole suite against a `postgres:16` service, on every pull request and
push to `main`.

## Trying a change inside a dependent

There is no image to build and nothing to run on its own. To try a kernel change inside a dependent,
install your clone over that repository's pin there, then run its tests without re-syncing:

```bash
uv pip install -e ../oaf-kernel
uv run --no-sync pytest
```

## How dependents pin it

A dependent names the kernel in `[tool.uv.sources]` with the git URL and a `tag` or a commit `rev`;
today the dependents pin a `rev`. The repository is public, so dependents, their CI and their image
builds fetch it over https with no key.

## Releases and tags

A release is a `v*` tag on `main`, created by a release manager. The version in `pyproject.toml`
at the tagged commit equals the tag without the `v`. Within a major, changes are additive; a change
that breaks callers is a major.

Until the automatic fan-out exists, every tag after `v0.2.0` passes a manual gate: each repository
in `dependents.yaml` must have a green nightly `kernel-contract.yml` run for the exact commit being
tagged. The steps are in [Releasing](RELEASING.md). Dependents then move to the new version in their
own pull requests.

## Rules for changes

- **Contracts are design.** Every type, operation, error code and test name comes from the glue
  repository's contract text. If the contract is wrong or missing something, it is fixed there
  first.
- **Suite method names are the contract's section 7 names, exactly.**
- **Every error code** is in `messages/en.json` and `messages/es.json` with the contract's text.
- **No runtime data here:** no schema, table, policy, role or database function.
- **Tests use planted values**, never real keys.

See also the platform's
[getting started](https://openagenticframework.github.io/OpenAgenticFramework/getting-started.html)
for running the whole platform with docker compose.

## Design rules

These hold for every change in this repository. A change that cannot keep one of them is a design question, not a patch.

- **Contracts are design changes.** Every type, Protocol, operation, error code and test name comes from
  the glue repository's contract text, verbatim. If the contract is missing something or is wrong, stop
  and say so on the issue; fix the contract in the glue repository first. A breaking change is a kernel
  **major**; within a major, changes are additive.
- **Suite names are the contract's section 7 names, exactly.** A deferred name is registered with
  `defer({name: phase}, __name__)`; `DEFERRED` is keyed by the declaring module, so two contracts
  that share a section 7 name can disagree about whether it is written yet. A database- or
  process-level name goes in `REAL_ONLY`, keyed by suite. The only skip allowed on a fake is reason
  `real_only`; the `pytest11` plugin fails any other.
  `tests/contract/test_section_7.py` holds every suite to its contract's whole list by exact count.
  When a contract gains or loses a name, run `python3 -I scripts/section_7.py <contracts dir> --write`
  and place the name in `tests/contract/section_7/accounts.yaml`.
- **Fakes are predictable and in memory**, follow the contract's section 6, and use the real kernel
  function wherever one exists (`approval_required`, the test evaluator, the lock rule, the expression
  library, the verifier). A fake never invents behaviour the contract does not state.
- **The kernel owns no runtime data.** No schema, table, policy, role or definer is created here.
- **Tenant comes from the credential.** No helper takes a tenant id as input. `scoped_transaction` stays
  the only door; nothing else calls `set_config('app.` or a bare `.begin()`.
- **The credential hash is a secret**: `SecretStr`, never in `repr`, a dump, a log or a span.
- **Every error code** in `messages/en.json` and `messages/es.json` with the contract's exact text;
  `test_every_error_code_has_en_and_es` must pass.
- **The kernel tasks of one phase all edit the same message files**: merge them in the order
  the repository's issues gives, each rebased on the last.
- **Tests use planted values**, never real keys; live tests stay behind the `live` marker.
- **Never tag a release, never publish the package.**
