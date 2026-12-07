# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Decide whether a change is documentation-only, so CI can skip the expensive checks.

OpenAgenticFramework#698. The rules, the ways of not knowing and the "read the classifier from the
base revision" discipline are the glue repository's (its #351); this is that classifier with this
repository's own exception lists, derived below.

Usage:
    python3 -I scripts/ci_docs_only.py <base> <head>

Prints one line per changed path (`light` or `heavy`, with the reason), then `docs_only=true` or
`docs_only=false`, and appends the same `docs_only=` line to $GITHUB_OUTPUT when it is set. It
always exits 0: the answer is the output, and any doubt is `false`.

A path is light by EXTENSION: a `*.md` file, or a `*.svg` or `*.png` file under `docs/`, and none
of the paths below -- plus the handful of prose templates named one by one in LIGHT_DOCS.
Any other file type is heavy wherever it is, including under `docs/` (a YAML,
JSON or script there may be something a check or the install reads -- `docs/_config.yml` is one). A
change is documentation-only when it has at least one path and every path is light.

**Which copy of this script runs.** CI never runs the pull request's own copy: the deciding step
takes this file from the trusted base revision (`git show <base>:scripts/ci_docs_only.py`), so a
pull request cannot edit the classifier to skip its own checks. A base with no copy of the script
answers `false`.

**Fail safe toward running.** Every way of not knowing answers `false`, which runs everything: an
all-zero base (a new branch or a first push), a base or head git cannot find, a failed diff, an
empty diff, and any exception. A wrong `false` costs one run; a wrong `true` merges an untested
change.

**Where the answer is read.** In `.github/workflows/test.yml`, inside the `test` job itself, not in
a separate `changes` job. `test` is a required check and oaf-kernel#288 rules that a required job
must never carry a job-level `if:` or a `needs:`, because either can SKIP it and GitHub counts a
skipped required check as passing. So the decision is a step of that job: the job always runs and
always reports, and on a documentation-only change its expensive steps -- the toolchain install,
ruff, mypy, oaf-lint and pytest -- are the things that skip. The cost that remains is the Postgres
service, the checkout and this script.

Nothing in this repository reads a markdown file from the tree, so there is NO heavy-docs
exception list -- see HEAVY_DOCS below for how that was established.
"""

import os
import re
import subprocess
import sys

# Markdown paths that are documentation but that a check in this repository READS, so a change to
# one must still run the suite. glue's list is `docs/overview/README.md`, `docs/operations/` and
# `docs/reviews/`; this repository's is EMPTY, and that is a finding rather than an omission.
#
# How it was derived (2026-11-29, against this branch's base):
#   * `git ls-files '*.md'` is 19 files: 7 at the repository root, 4 under `.github/`, 7 under
#     `docs/` and `measurements/cel_candidates/RESULTS.md`.
#   * searched `tests/` and `src/` for `docs`, for `.md`, and for every file-reading form
#     (`open(`, `read_text`, `glob(`, `rglob`) near either. Every hit is one of three kinds:
#       - prose in a docstring -- e.g. tests/test_dependents.py cites `docs/RELEASING.md` as the
#         thing that reads `dependents.yaml`; it reads the YAML, not the document;
#       - a reference to the GLUE repository's `docs/architecture/contracts/*.md`, which is not a
#         file in this repository at all (every module under src/oaf_kernel/contracts/ names one);
#       - a synthetic name: `readme.md` and `notes.md` written into `tmp_path` by
#         tests/test_lint.py,
#         `NOTES.md` / `HELLO.md` in the fake-GitHub tests. None is a tracked path.
#   * `docs/_config.yml` is the only thing under `docs/` a build would read, and it is YAML, so it
#     is heavy by extension already.
# There is therefore no markdown path here whose change needs the suite. Verified by
# tests/test_ci_docs_only.py, which also fails if this tuple is quietly filled with a path that
# nothing reads.
HEAVY_DOCS: tuple[str, ...] = ()

DOCS_IMAGE_EXTS = (".svg", ".png")

# Markdown that IS prose although it sits under a heavy directory, named by EXACT PATH.
#
# `.github/` stays in HEAVY_MD_DIRS, so anything new under it arrives HEAVY -- the safe direction.
# These four are named individually because they are the GitHub templates and nothing reads them,
# and because editing one is a documentation-only change we actually make.
#
# The precedent, stated carefully because it is easy to overclaim: #326 deleted a duplicate
# pull-request template and paid the whole 4m16 `test` job for one prose file. This allowlist would
# NOT have made that pull request free: the file it deleted was
# `.github/PULL_REQUEST_TEMPLATE.md`,
# the upper-case twin, which is not below and must not be: it no longer exists, and an allowlist
# entry for a path that is not in the tree is the kind of rot the inventory check exists to stop.
# What #326 shows is that this CLASS of change costs a full run; the four paths below are the ones
# still in the tree that can produce it.
#
# Derived 2026-11-30 against this branch. `git ls-files '.github/**/*.md' '.github/*.md'` is exactly
# four files, and each was read and searched for:
#   * ISSUE_TEMPLATE/bug_report.md, ISSUE_TEMPLATE/feature_request.md -- GitHub issue forms (YAML
#     front matter plus prose). Referenced by nothing in the repository.
#   * ISSUE_TEMPLATE/kernel-release.md -- the release issue form. Named by .github/CODEOWNERS and by
#     docs/RELEASING.md, and neither is a check READING the file: CODEOWNERS decides who reviews a
#     change to it, which the documentation-only gate does not affect, and RELEASING.md is prose.
#   * pull_request_template.md -- the pull-request checklist. Referenced by nothing.
# No workflow, script or test opens any of them. A FIFTH file appearing under `.github/` is heavy by
# default and scripts/ci_docs_only_inventory.py fails until somebody classifies it on purpose.
#
# Exact paths only, never a directory prefix: a prefix here would hand back the hole this closes.
LIGHT_DOCS = (
    ".github/ISSUE_TEMPLATE/bug_report.md",
    ".github/ISSUE_TEMPLATE/feature_request.md",
    ".github/ISSUE_TEMPLATE/kernel-release.md",
    ".github/pull_request_template.md",
)


# Where a `*.md` file may be a fixture, a template or something packaged rather than documentation,
# so markdown there is heavy. Derived from the directories this repository actually has
# (`.github`, `docs`, `measurements`, `src`, `scripts`, `tests`): every one of them except `docs/`
# holds code, tests, issue and pull-request templates, or files hatchling ships inside the wheel.
#
# `src/` is on the list for a reason beyond "it holds code": a markdown file there would be a
# shipped RUNTIME ASSET -- oaf-api carries `src/oaf_api/m15_assistant/prompts/{en,es}.md`, which a
# test asserts -- so a `*.md` under a source tree is not documentation at all. This repository has
# none today; the list is what keeps that true if one appears.
#
# tests/test_ci_docs_only.py classifies every TRACKED markdown file against this list, so a new
# top-level directory holding markdown cannot be classified light by omission.
HEAVY_MD_DIRS = (".github/", "src/", "scripts/", "tests/", "measurements/")

_ZERO = re.compile(r"^0+$")
_SHA = re.compile(r"^[0-9a-f]{7,64}$")


def classify(path: str) -> tuple[bool, str]:
    """(light, reason) for one changed path.

    HEAVY_DOCS is tested FIRST and so wins over LIGHT_DOCS: if a check ever reads one of the
    templates, naming it in HEAVY_DOCS is enough to make it heavy again without editing anything
    else. tests/test_ci_docs_only.py asserts the two sets are disjoint today.
    """
    for heavy in HEAVY_DOCS:
        if path == heavy or (heavy.endswith("/") and path.startswith(heavy)):
            return False, f"read by a check ({heavy})"
    if path in LIGHT_DOCS:
        return True, "prose template, read by no check"
    if path.startswith("docs/") and path.endswith(DOCS_IMAGE_EXTS):
        return True, "image under docs/"
    if path.endswith(".md"):
        for heavy in HEAVY_MD_DIRS:
            if path.startswith(heavy):
                return False, f"markdown under {heavy}"
        return True, "markdown file"
    return False, "not documentation"


def decide(paths: list[str]) -> tuple[bool, list[str]]:
    """(docs_only, report lines). An empty change is not documentation-only."""
    if not paths:
        return False, ["heavy  <no changed paths: cannot tell, so run>"]
    lines, light_all = [], True
    for path in paths:
        light, reason = classify(path)
        light_all = light_all and light
        lines.append(f"{'light' if light else 'heavy'}  {path}  ({reason})")
    return light_all, lines


def changed_paths(base: str, head: str) -> list[str] | None:
    """The changed paths from the merge base of base and head to head; None when git cannot say."""
    if not (_SHA.match(base) and _SHA.match(head)) or _ZERO.match(base):
        return None
    r = subprocess.run(
        ["git", "diff", "--no-renames", "--name-only", "-z", f"{base}...{head}"],
        capture_output=True,
    )
    if r.returncode != 0:
        sys.stderr.write(r.stderr.decode(errors="replace"))
        return None
    return [p for p in r.stdout.decode(errors="replace").split("\0") if p]


def main(argv: list[str]) -> int:
    docs_only = False
    try:
        if len(argv) != 3:
            print("usage: ci_docs_only.py <base> <head>", file=sys.stderr)
            print("heavy  <bad arguments: cannot tell, so run>")
        else:
            paths = changed_paths(argv[1], argv[2])
            if paths is None:
                print(f"heavy  <no usable range {argv[1]!r}...{argv[2]!r}: cannot tell, so run>")
            else:
                docs_only, lines = decide(paths)
                print("\n".join(lines))
    except Exception as exc:  # any doubt runs everything
        print(f"heavy  <error: {exc!r}: cannot tell, so run>")
        docs_only = False
    line = f"docs_only={'true' if docs_only else 'false'}"
    print(line)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(line + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
