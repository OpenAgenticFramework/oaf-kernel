# Releasing oaf-kernel

A kernel release is a `v*` tag on `main`. Every dependent pins one tag, so a tag is the moment a
change reaches the platform. This file is the gate a tag passes through (ADR 0021 point 7) until the
automatic fan-out of ADR 0021 point 6 is live (P1-38).

Only a release manager tags (see `.github/CODEOWNERS`). Agents never tag and never publish.

## Why there is a manual gate

ADR 0021 point 6 runs every dependent's contract tests on every kernel pull request, through a GitHub
App that does not exist yet. Until it does, each dependent runs `kernel-contract.yml` **nightly**
against `oaf-kernel`'s `main` (point 7). That finds a breaking change a day late, so a tag is held
until every dependent has a green nightly run **for the exact commit being tagged**. With no
cross-repository token, nothing can check that automatically: the person tagging checks it by hand
and links each run.

## The gate

Before creating a `v*` tag:

1. **Open a release issue** from the *Kernel release* template (`.github/ISSUE_TEMPLATE/kernel-release.md`),
   one per tag, titled `Kernel release vX.Y.Z`.
2. **Choose the commit.** It is a commit on `main` that the dependents' most recent nightly runs
   installed. Write its full 40-character sha in the issue. If `main` has moved since those runs, either
   tag the commit they tested or wait for the next nightly; never tag a commit no nightly ran against.
3. **List the dependents** from `dependents.yaml` **at that commit**. The issue has one line per entry;
   none may be left out or marked not applicable.
4. **For each dependent, link a run** of its `kernel-contract.yml` that:
   - was started by the nightly schedule;
   - **completed with conclusion `success`**;
   - has a job summary whose `kernel sha: <sha>` line is **exactly** the full sha from step 2.

   Compare the sha in the **job summary**, not the run's title. A scheduled run's `run-name` reads
   `kernel-contract nightly` and names no commit; the summary records the sha that run actually
   resolved and installed. A run that was still pending, was cancelled, failed, or recorded a
   different sha does not count, whatever it is called. A missing run is a failed gate.
5. **Check the version.** `version` in `pyproject.toml` at that commit equals the tag without the `v`.
   A change that breaks callers is a **major**; additive changes are a minor (ADR 0021 point 8).
6. **Tag** that commit, push the tag, link the tag in the issue and close it.

If any step fails, do not tag. Note in the issue what failed and leave it open.

## Dependents

`dependents.yaml` lists every repository that pins the kernel today, sorted by `repo`, with the
workflow that runs its contract tests. `tests/test_dependents.py` checks its schema and the CI job
`dependents-schema` runs that test on every pull request. A repository joins the list once it pins
the kernel and has a `kernel-contract.yml`; it leaves when it stops pinning. Changes to the file need a
release manager's review.

## After the gate becomes automatic

When P1-38's fan-out is live, every kernel pull request and tag dispatches each dependent's contract
tests and fails closed on a missing result. This file is then updated to say the gate is automatic;
until that change lands, the manual gate above is the rule for every tag after `v0.2.0`.
