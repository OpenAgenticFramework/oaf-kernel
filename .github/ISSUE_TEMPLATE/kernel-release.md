---
name: Kernel release
about: The tag gate for one oaf-kernel release (docs/RELEASING.md). File one for every v* tag.
title: "Kernel release vX.Y.Z"
labels: []
assignees: []
---

Follow `docs/RELEASING.md`. Do not tag until every box is ticked.

**Version:** vX.Y.Z
**Commit to tag (full 40-character sha on `main`):** `<sha>`
**Major or minor:** <minor: additive only | major: breaks callers, and why>

## Dependents

One line for every entry in `dependents.yaml` **at that commit**. None may be left out.

For each, link a `kernel-contract.yml` run that was started by the nightly schedule, completed with
conclusion **success**, and whose **job summary** reads `kernel sha: <the sha above>` exactly. The run
title does not name the sha; compare the summary.

- [ ] `oaf-api`: <run link>, summary sha matches

## Before tagging

- [ ] The dependents above are exactly the entries of `dependents.yaml` at the commit to tag.
- [ ] Every linked run is green and its summary sha equals the commit to tag.
- [ ] `version` in `pyproject.toml` at that commit is `X.Y.Z`.

## After tagging

- [ ] Tag pushed: <link to the tag>
