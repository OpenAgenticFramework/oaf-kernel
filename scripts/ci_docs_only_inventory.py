# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every tracked markdown file is classified on purpose -- checked where the gate cannot silence it.

OpenAgenticFramework#698. scripts/ci_docs_only.py is a DENY list: `*.md` is light by extension
(#698 rule 1) and markdown is heavy only under a directory HEAVY_MD_DIRS names. So markdown in a
directory nobody has named yet falls through to LIGHT -- and the pull request that ADDS such a
directory is itself classified documentation-only.

**That is the whole reason this is a separate script, run by an UNGATED job.** Measured on this
branch before the fix: a tree whose only change is `prompts/system.md` prints
`light  prompts/system.md  (markdown file)` and `docs_only=true`, so the gated work skips -- and the
unit-suite assertion that would have caught it is inside that gated work. A guard the gate can
switch off is indistinguishable from a guard that passed, which is the one fault family this
repository keeps paying for.

So this runs as a step of `Validate Repository Files` in .github/workflows/ci.yml, which carries no
documentation-only gate and no `needs:`, and is a required check.

**The rule.** A tracked `*.md` is light at the repository root, under `docs/`, and at the exact
paths named in the classifier's LIGHT_DOCS -- and nowhere else.
Anywhere else it is code-adjacent -- a fixture, an issue or pull-request template, or a shipped
runtime asset, like oaf-api's `src/oaf_api/m15_assistant/prompts/{en,es}.md` -- so its directory
belongs in HEAVY_MD_DIRS.

There is a second half, `undecided()`: markdown under a directory whose files are classified one
by one -- `.github/` -- that is in NEITHER list. Those arrive heavy, which is safe, so it is not a
correctness failure; it is reported because the point of an exact-path allowlist is that somebody
read each file, and an unlisted one is a file nobody read.

This does NOT invert the classifier to deny-by-default, which #698 rule 1 forbids: the gate's own
default stays light, and a new documentation directory under `docs/` stays light. Only the tracked
inventory is checked, and only against what git reports.

**The polarity is the OPPOSITE of the classifier's, deliberately.** The classifier answers `false`
on every way of not knowing, because not knowing must run the jobs. Here not knowing must FAIL: a
`git ls-files` that errors, or one that answers without `README.md` in it, is a broken instrument
rather than an empty inventory, and reporting it as "nothing wrong" is the silence this script
exists to prevent.

Exits 0 when every tracked markdown file is classified as it should be, and 1 otherwise, naming each
file and the directory to add.
"""

import subprocess
import sys
from pathlib import Path

# `python3 -I` implies `-P`, so the script's own directory is NOT on sys.path. Add it, or the import
# below fails in exactly the environment CI runs this in.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import ci_docs_only as cdo  # noqa: E402


def in_heavy_docs(path: str) -> bool:
    """Whether a path is a document a check reads (HEAVY_DOCS), and so heavy on purpose."""
    return any(path == h or (h.endswith("/") and path.startswith(h)) for h in cdo.HEAVY_DOCS)


def want_light(path: str) -> bool:
    """Where a tracked markdown file is documentation: the repository root, `docs/`, LIGHT_DOCS."""
    if in_heavy_docs(path):
        return False
    if path in cdo.LIGHT_DOCS:
        return True
    return "/" not in path or path.startswith("docs/")


# Directories whose markdown is classified one file at a time, so a new file there must be a
# DECISION rather than a default. `.github/` is the only one: its templates are prose a check never
# reads, named in LIGHT_DOCS, while `.github/workflows/` and anything else under it is heavy.
DECIDE_BY_PATH = (".github/",)


def undecided(paths: list[str]) -> list[str]:
    """Markdown under a DECIDE_BY_PATH directory that is in neither list, so nobody chose.

    These arrive HEAVY, which is the safe direction and costs only one run -- so this is not a
    correctness failure. It is reported because the point of an exact-path allowlist is that each
    file was looked at: an unlisted one is a file nobody has read, sitting in the directory where
    both answers are plausible.
    """
    out = []
    for path in sorted(paths):
        if not path.startswith(DECIDE_BY_PATH) or path in cdo.LIGHT_DOCS or in_heavy_docs(path):
            continue
        out.append(
            f"{path}: markdown under {DECIDE_BY_PATH[0]} is classified by exact path and this one "
            "is in neither list. It is heavy by default, which is safe but undecided: add it to "
            "LIGHT_DOCS in scripts/ci_docs_only.py if it is prose no check reads, or to HEAVY_DOCS "
            "with the reason if a check reads it"
        )
    return out


def unclassified(paths: list[str]) -> list[str]:
    """One line per tracked markdown file the classifier calls something it should not."""
    out = []
    for path in sorted(paths):
        light = cdo.classify(path)[0]
        if light and not want_light(path):
            top = path.split("/")[0]
            out.append(
                f"{path}: classified LIGHT, but markdown outside the repository root and docs/ is "
                f"code-adjacent -- add '{top}/' to HEAVY_MD_DIRS in scripts/ci_docs_only.py, or "
                f"move the file"
            )
        elif not light and not in_heavy_docs(path) and want_light(path):
            out.append(
                f"{path}: classified HEAVY, but it is documentation -- it should be light unless a "
                f"check reads it, and then it belongs in HEAVY_DOCS with the reason"
            )
    return out


def tracked_markdown() -> list[str]:
    r = subprocess.run(["git", "ls-files", "-z", "--", "*.md"], capture_output=True)
    if r.returncode != 0:
        sys.stderr.write(r.stderr.decode(errors="replace"))
        raise SystemExit(
            "git ls-files failed: the inventory could not be read, so this is a failure"
        )
    return [p for p in r.stdout.decode(errors="replace").split("\0") if p]


def main() -> int:
    paths = tracked_markdown()
    # The positive control, inside the instrument. An empty or near-empty answer is a broken reader,
    # and `Validate Repository Files` already asserts README.md exists two steps earlier.
    if "README.md" not in paths:
        print(
            f"the inventory came back with {len(paths)} file(s) and no README.md: that is a broken "
            "reader, not an empty tree",
            file=sys.stderr,
        )
        return 1
    bad = unclassified(paths)
    for line in bad:
        print(f"::error title=markdown classified wrongly::{line}")
    open_questions = undecided(paths)
    for line in open_questions:
        print(f"::error title=markdown nobody classified::{line}")
    print(
        f"{len(paths)} tracked markdown file(s) checked, {len(bad)} wrongly classified, "
        f"{len(open_questions)} undecided"
    )
    return 1 if bad or open_questions else 0


if __name__ == "__main__":
    sys.exit(main())
