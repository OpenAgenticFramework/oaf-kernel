# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""OpenAgenticFramework#698: the documentation-only decision that lets a docs change skip the suite.

Two halves, like glue's guard of the same shape.

The RULES, in scripts/ci_docs_only.py: what is light, what is heavy, and the ways of not knowing,
which must all answer `false`.

The WIRING, in .github/workflows/test.yml, read as text the way tests/test_ci_draft_gate.py reads
it. `test` is a required check, so the dangerous shapes are different from glue's and all four are
reported here:

* a job other than `test` reading the decision -- nothing else may be gated on it;
* a step after the decision that dropped the gate, so the saving silently disappears;
* `test` acquiring a job-level `if:` or a `needs:`. This is the local form of glue's
  `!cancelled()` requirement. glue gates a required job at JOB level and needs `!cancelled()` so a
  failed `changes` job cannot skip it; here there is no `changes` job to fail, and the equivalent
  hazard is `test` becoming skippable at all -- a skipped required check counts as passing
  (oaf-kernel#288);
* the classifier being run from the pull request's own copy instead of the base revision.

This file is in the unit suite, which the gated `test` job runs. That is sound and not circular: a
change that could break the gate is a change to a workflow, to scripts/ci_docs_only.py or to this
file, and every one of those paths is heavy, so the decision is `false` and this guard runs. A
documentation-only change cannot reach any of them.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from test_ci_draft_gate import jobs

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "ci_docs_only.py"
TEST_WORKFLOW = ROOT / ".github" / "workflows" / "test.yml"

sys.path.insert(0, str(ROOT / "scripts"))
import ci_docs_only as cdo  # noqa: E402
import ci_docs_only_inventory as inv  # noqa: E402

# The gate, as it must appear in every step after the decision. Exact text, not a substring of a
# looser one: `assertIn("docs_only", cond)` would pass on a condition that inverted the comparison.
GATE = "(github.event_name != 'pull_request' || steps.decide.outputs.docs_only != 'true')"
# The two halves of "read the classifier from the trusted base revision".
FROM_BASE = 'git show "$BASE:scripts/ci_docs_only.py" > "$cls"'
RUN_COPY = 'python3 -I "$cls"'
# The shapes that mean the pull request's own copy is being run.
OWN_COPY = ("python3 -I scripts/", 'scripts/ci_docs_only.py "$BASE"')

GATED_JOB = "test"

# The inventory half, and the UNGATED job that must run it. `Validate Repository Files` carries no
# documentation-only gate and no `needs:`, so a documentation-only change cannot switch it off.
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
INVENTORY_CMD = "python3 -I -B scripts/ci_docs_only_inventory.py"
UNGATED_JOB = "validate"


# --------------------------------------------------------------------------- the rules


def test_plain_documentation_is_light():
    for p in (
        "README.md",
        "CONTRIBUTING.md",
        "THIRD_PARTY_NOTICES.md",
        "docs/index.md",
        "docs/SPEC.md",
        "docs/RELEASING.md",
        "docs/development.md",
        "docs/how-it-works.md",
        "notes/a/b/c.md",
    ):
        assert cdo.classify(p)[0], p


def test_an_image_under_docs_is_light():
    assert cdo.classify("docs/diagram.svg")[0]
    assert cdo.classify("docs/img/flow.png")[0]


def test_markdown_where_it_may_be_a_fixture_or_template_is_heavy():
    for p in (
        # under .github/ but NOT one of the four named templates: heavy, the safe direction
        ".github/ISSUE_TEMPLATE/something_new.md",
        ".github/workflows/README.md",
        "src/oaf_kernel/README.md",
        "tests/fixtures/a.md",
        "measurements/cel_candidates/RESULTS.md",
    ):
        assert not cdo.classify(p)[0], p


def test_the_named_prose_templates_are_light():
    """LIGHT_DOCS: exact paths under a heavy directory, because nothing reads them.

    Editing one of these is a documentation-only change, and before the allowlist it paid the whole
    `test` job. `.github/` stays in HEAVY_MD_DIRS, so this is four paths rather than a directory.
    """
    assert cdo.LIGHT_DOCS == (
        ".github/ISSUE_TEMPLATE/bug_report.md",
        ".github/ISSUE_TEMPLATE/feature_request.md",
        ".github/ISSUE_TEMPLATE/kernel-release.md",
        ".github/pull_request_template.md",
    )
    for path in cdo.LIGHT_DOCS:
        light, reason = cdo.classify(path)
        assert light, path
        assert reason == "prose template, read by no check", path
    assert cdo.decide([".github/pull_request_template.md"])[0] is True


def test_every_allowlisted_path_is_a_file_that_exists():
    """An allowlist entry for a path not in the tree is rot, and rot is what hides a mistake.

    The duplicate `.github/PULL_REQUEST_TEMPLATE.md` deleted by #326 is deliberately NOT in
    LIGHT_DOCS for exactly this reason: it is gone, so naming it would be an entry nobody could
    check.
    """
    for path in cdo.LIGHT_DOCS:
        assert (ROOT / path).is_file(), f"{path} is in LIGHT_DOCS but not in the tree"
    tracked = subprocess.run(
        ["git", "ls-files", "-z", "--", ".github/*.md", ".github/**/*.md"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    ).stdout.decode()
    found = sorted(x for x in tracked.split("\0") if x)
    assert found == sorted(cdo.LIGHT_DOCS), (
        "every markdown file under .github/ should be classified by name; the tree has "
        f"{found} and LIGHT_DOCS has {sorted(cdo.LIGHT_DOCS)}"
    )


def test_an_allowlist_entry_is_an_exact_path_never_a_directory():
    """A prefix here would hand back the whole hole the allowlist closes."""
    for path in cdo.LIGHT_DOCS:
        assert not path.endswith("/"), path
        assert path.endswith(".md"), path


def test_the_two_lists_cannot_disagree_about_a_path():
    """HEAVY_DOCS wins over LIGHT_DOCS, and nothing is in both today."""
    assert set(cdo.LIGHT_DOCS).isdisjoint(set(cdo.HEAVY_DOCS))
    assert cdo.classify("x/y.md") == cdo.classify("x/y.md")  # pure


def test_everything_else_is_heavy():
    for p in (
        ".github/workflows/test.yml",
        "pyproject.toml",
        "uv.lock",
        "dependents.yaml",
        "src/oaf_kernel/context.py",
        "tests/test_ids.py",
        "scripts/ci_docs_only.py",
        # by extension: only .md anywhere, and .svg/.png under docs/, are light
        "docs/_config.yml",
        "docs/a.txt",
        "docs/a.yaml",
        "docs/a.json",
        "docs/a.py",
        "docs/a.sh",
        "docs/Makefile",
        "docs/a.jpg",
        # case-sensitively: an unexpected spelling is a reason to run, not to skip
        "README.MD",
        "docs/a.SVG",
        "docs/a.PNG",
        # a `.md` in the name but not at the end
        "docs.md.bak",
        "docsx/a.md.txt",
        # .svg and .png are light only under docs/
        "logo.svg",
        "assets/a.png",
    ):
        assert not cdo.classify(p)[0], p


def test_the_heavy_markdown_prefix_is_a_directory_not_a_string_prefix():
    # `srcs-notes.md` is not under `src/`; `tests-plan.md` is not under `tests/`.
    assert cdo.classify("srcs-notes.md")[0]
    assert cdo.classify("tests-plan.md")[0]


def tracked_markdown() -> list[str]:
    paths = subprocess.run(
        ["git", "ls-files", "*.md"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.split()
    # The positive control: a reader that found nothing would make the assertion below vacuous.
    assert len(paths) > 10, f"git ls-files found {len(paths)} markdown files; the tree has more"
    assert "README.md" in paths
    return paths


def test_every_tracked_markdown_file_is_classified_on_purpose():
    """HEAVY_MD_DIRS cannot go quietly stale: a new place holding markdown is a decision.

    This shares `unclassified()` with scripts/ci_docs_only_inventory.py rather than restating the
    rule, so the thing asserted here is the thing the ungated job runs. The ungated job is what
    actually protects the tree -- see test_the_inventory_runs_in_an_ungated_job below for why this
    assertion on its own is not enough.
    """
    assert inv.unclassified(tracked_markdown()) == []


def test_the_classifier_calls_a_new_top_level_markdown_directory_light():
    """The hole the inventory exists to close, asserted rather than described.

    HEAVY_MD_DIRS is a DENY list, so markdown in a directory nobody has named falls through to
    light. `prompts/system.md` -- a runtime asset, the shape oaf-api actually ships -- is therefore
    classified documentation-only, which skips the gated job. That is why the inventory cannot live
    only in the gated unit suite.
    """
    assert cdo.classify("prompts/system.md")[0] is True
    assert cdo.decide(["prompts/system.md"])[0] is True
    assert inv.unclassified(["prompts/system.md"]) != []
    assert "add 'prompts/'" in inv.unclassified(["prompts/system.md"])[0]


def run_inventory(cwd, env) -> tuple[int, str]:
    """The real inventory script, run the way ci.yml runs it (`-I`, so no implicit sys.path)."""
    r = subprocess.run(
        [sys.executable, "-I", str(ROOT / "scripts" / "ci_docs_only_inventory.py")],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
    )
    return r.returncode, r.stdout + r.stderr


def test_the_inventory_script_passes_on_a_tree_whose_markdown_is_placed_properly(repo):
    repo.commit({"README.md": "r\n", "docs/guide.md": "g\n"})
    rc, out = run_inventory(repo.path, repo.env)
    assert rc == 0, out
    assert "0 wrongly classified" in out


def test_the_inventory_script_fails_and_names_a_new_top_level_markdown_file(repo):
    repo.commit({"README.md": "r\n", "prompts/system.md": "s\n"})
    rc, out = run_inventory(repo.path, repo.env)
    assert rc == 1, out
    assert "prompts/system.md" in out
    assert "add 'prompts/'" in out


def test_the_inventory_script_fails_on_a_broken_reader_rather_than_reporting_nothing_wrong(repo):
    """Opposite polarity to the classifier: not knowing must FAIL here, not pass.

    A tree with no README.md means the reader is broken or pointed at the wrong place. Reporting
    "nothing wrong" would be the silence this whole script exists to prevent.
    """
    repo.commit({"docs/guide.md": "g\n"})
    rc, out = run_inventory(repo.path, repo.env)
    assert rc == 1, out
    assert "broken reader" in out


def test_this_repository_has_no_heavy_docs_exception_and_says_so():
    """The derivation is in the comment above HEAVY_DOCS: nothing here reads a markdown file.

    Stated as a test rather than only as prose, so filling the tuple with a path nothing reads
    fails instead of passing quietly. An entry has to be a tracked path AND be named somewhere
    under tests/ or src/, which is what "a check reads it" looks like from here.
    """
    assert cdo.HEAVY_DOCS == (), (
        "a heavy-docs exception appeared: each entry must be a markdown path that a check in THIS "
        "repository reads, and the comment above HEAVY_DOCS must say how that was established"
    )
    for entry in cdo.HEAVY_DOCS:
        assert (ROOT / entry).exists(), entry
        found = subprocess.run(
            ["git", "grep", "-l", "--", entry.rstrip("/"), "tests", "src"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        assert found.stdout.strip(), (
            f"{entry} is in HEAVY_DOCS but nothing under tests/ or src/ names it"
        )


def test_all_light_is_docs_only():
    assert cdo.decide(["README.md", "docs/index.md"])[0]


def test_one_heavy_path_makes_the_change_heavy():
    assert not cdo.decide(["README.md", "docs/index.md", "pyproject.toml"])[0]


def test_a_change_to_the_classifier_itself_is_heavy():
    assert not cdo.decide(["scripts/ci_docs_only.py"])[0]


def test_no_paths_is_not_docs_only():
    assert not cdo.decide([])[0]


# --------------------------------------------------------------------------- the script, end to end


@pytest.fixture
def repo(tmp_path: Path):
    """A throwaway git repository, and the base commit the ranges below start from."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_AUTHOR_NAME="t",
        GIT_AUTHOR_EMAIL="t@example.com",
        GIT_COMMITTER_NAME="t",
        GIT_COMMITTER_EMAIL="t@example.com",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
    )
    env.pop("GITHUB_OUTPUT", None)

    class Repo:
        def __init__(self) -> None:
            self.path = tmp_path / "repo"
            self.path.mkdir()
            self.env = env
            self.git("init", "-q", "-b", "main")
            self.base = self.commit({"pyproject.toml": "x\n", "docs/a.md": "a\n"})

        def git(self, *args: str) -> str:
            return subprocess.run(
                ["git", *args],
                cwd=self.path,
                env=self.env,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

        def commit(self, files: dict[str, str]) -> str:
            for name, text in files.items():
                (self.path / name).parent.mkdir(parents=True, exist_ok=True)
                (self.path / name).write_text(text)
                self.git("add", name)
            self.git("commit", "-q", "-m", "c")
            return self.git("rev-parse", "HEAD")

        def run(self, *args: str, output: str | None = None) -> str:
            e = dict(self.env)
            if output:
                e["GITHUB_OUTPUT"] = output
            r = subprocess.run(
                [sys.executable, "-I", str(SCRIPT), *args],
                cwd=self.path,
                env=e,
                capture_output=True,
                text=True,
            )
            assert r.returncode == 0, r.stderr
            return r.stdout.splitlines()[-1]

    return Repo()


def test_a_docs_only_range_is_true_and_reaches_github_output(repo, tmp_path: Path):
    head = repo.commit({"docs/a.md": "b\n", "README.md": "c\n"})
    out = tmp_path / "out"
    assert repo.run(repo.base, head, output=str(out)) == "docs_only=true"
    assert out.read_text() == "docs_only=true\n"


def test_a_range_touching_the_sources_is_false(repo):
    head = repo.commit({"docs/a.md": "b\n", "pyproject.toml": "y\n"})
    assert repo.run(repo.base, head) == "docs_only=false"


def test_a_rename_out_of_a_heavy_path_is_false(repo):
    repo.git("mv", "pyproject.toml", "docs/pyproject.md")
    repo.git("commit", "-q", "-m", "mv")
    assert repo.run(repo.base, repo.git("rev-parse", "HEAD")) == "docs_only=false"


def test_the_base_is_the_merge_base_not_the_base_tip(repo):
    # main moves on with a heavy change after the branch is cut; the branch itself is docs only.
    repo.git("checkout", "-q", "-b", "topic")
    head = repo.commit({"docs/c.md": "c\n"})
    repo.git("checkout", "-q", "main")
    tip = repo.commit({"pyproject.toml": "moved\n"})
    assert repo.run(tip, head) == "docs_only=true"


def test_every_way_of_not_knowing_is_false(repo, tmp_path: Path):
    head = repo.commit({"docs/a.md": "b\n"})
    out = tmp_path / "out"
    cases = [
        (),  # no arguments (a dispatch passes two empty ones)
        ("", ""),  # dispatch
        ("0" * 40, head),  # a new branch's push
        ("f" * 40, head),  # a base git does not have
        (repo.base, "not-a-sha"),  # a malformed head
        (head, head),  # an empty range
    ]
    for args in cases:
        assert repo.run(*args, output=str(out)) == "docs_only=false", args
    assert out.read_text() == "docs_only=false\n" * len(cases)


# --------------------------------------------------------------------------- the wiring


def steps_of(block: str) -> list[list[str]]:
    """Each step of a job, as its lines. The first line of a step is the one carrying the dash."""
    found = re.search(r"^    steps:\n", block, re.M)
    assert found, "the job has no steps:"
    out: list[list[str]] = []
    current: list[str] | None = None
    for line in block[found.end() :].splitlines():
        if re.match(r"^      - ", line):
            if current is not None:
                out.append(current)
            current = [line]
        elif current is not None:
            current.append(line)
    if current is not None:
        out.append(current)
    return out


def step_label(step: list[str]) -> str:
    for line in step:
        found = re.search(r"(?:- )?name:\s*(.+?)\s*$", line)
        if found:
            return found.group(1).strip("'\"")
    return step[0].strip().lstrip("- ")


def step_if(step: list[str]) -> str:
    for line in step:
        found = re.match(r"^\s+(?:- )?if:\s*(.*)$", line)
        if found:
            return found.group(1)
    return ""


def gate_problems(text: str) -> list[str]:
    """What is wrong with how this workflow reads the decision; empty when nothing is."""
    problems: list[str] = []
    blocks = jobs(text)
    if GATED_JOB not in blocks:
        return [f"no `{GATED_JOB}` job"]
    block = blocks[GATED_JOB]

    # `test` is a required check. Anything that can make it SKIP turns it green without running:
    # a job-level condition, or a dependency that failed or was skipped (oaf-kernel#288). This is
    # the local form of glue's `!cancelled()` rule, which exists for the same reason.
    for key in ("if", "needs"):
        if re.search(rf"^    {key}:", block, re.M):
            problems.append(
                f"{GATED_JOB}: required, and a job-level `{key}:` can SKIP it; a skipped required "
                "check counts as passing"
            )

    steps = steps_of(block)
    ids = [i for i, s in enumerate(steps) if any(re.match(r"^\s+id: decide\s*$", x) for x in s)]
    if not ids:
        return problems + [f"{GATED_JOB}: no step with `id: decide`, so nothing decides"]
    at = ids[0]
    body = "\n".join(line for line in steps[at] if not line.lstrip().startswith("#"))
    if FROM_BASE not in body or RUN_COPY not in body:
        problems.append("the deciding step does not run the classifier from the base revision")
    if any(shape in body for shape in OWN_COPY):
        problems.append("the deciding step runs the pull request's own copy of the classifier")

    before = "\n".join("\n".join(s) for s in steps[:at])
    if "fetch-depth: 0" not in before:
        problems.append(
            "no full-depth checkout before the decision, so the base revision may be unreachable"
        )

    for step in steps[at + 1 :]:
        if GATE not in step_if(step):
            problems.append(
                f"{GATED_JOB}: step {step_label(step)!r} runs after the decision without the "
                "documentation-only gate"
            )

    for name, other in blocks.items():
        if name == GATED_JOB:
            continue
        if "steps.decide" in other or "needs.changes" in other:
            problems.append(f"light job {name} reads the decision")
    return problems


def test_the_parser_sees_the_workflow():
    """The positive control. Every assertion below is worthless if this file reads as empty."""
    text = TEST_WORKFLOW.read_text()
    blocks = jobs(text)
    assert set(blocks) == {"dependents-schema", "test"}
    steps = steps_of(blocks["test"])
    assert len(steps) >= 10
    assert step_label(steps[0]) == "A draft runs this check when it is marked ready"
    assert step_label(steps[2]) == "Decide whether this change is documentation-only"


def test_the_workflow_has_no_problem():
    assert gate_problems(TEST_WORKFLOW.read_text()) == []


def _plant(old: str, new: str) -> list[str]:
    text = TEST_WORKFLOW.read_text()
    planted = text.replace(old, new, 1)
    assert planted != text, f"could not plant: {old!r} not found"
    return gate_problems(planted)


def test_it_reports_a_step_that_dropped_the_gate():
    got = _plant(
        "      - run: uv run pytest\n        if: ${{ " + GATE + " }}\n",
        "      - run: uv run pytest\n",
    )
    assert got == [
        "test: step 'run: uv run pytest' runs after the decision without the "
        "documentation-only gate"
    ]


def test_it_reports_the_required_job_made_skippable():
    """glue's `!cancelled()` case in this repository's terms: `test` must not be skippable."""
    for key, value in (("needs", "[dependents-schema]"), ("if", "${{ true }}")):
        got = _plant("  test:\n    name: test\n", f"  test:\n    name: test\n    {key}: {value}\n")
        assert got == [
            f"test: required, and a job-level `{key}:` can SKIP it; a skipped required check "
            "counts as passing"
        ], key


def test_it_reports_the_classifier_run_from_the_pull_requests_own_copy():
    got = _plant(
        'python3 -I "$cls" "$BASE" "$HEAD"', 'python3 -I scripts/ci_docs_only.py "$BASE" "$HEAD"'
    )
    assert got == [
        "the deciding step does not run the classifier from the base revision",
        "the deciding step runs the pull request's own copy of the classifier",
    ]


def test_it_reports_a_light_job_that_reads_the_decision():
    got = _plant(
        "  dependents-schema:\n",
        "  dependents-schema:\n    if: ${{ steps.decide.outputs.docs_only != 'true' }}\n",
    )
    assert got == ["light job dependents-schema reads the decision"]


def test_it_reports_a_shallow_checkout_before_the_decision():
    got = _plant("          fetch-depth: 0", "          fetch-depth: 1")
    assert got == [
        "no full-depth checkout before the decision, so the base revision may be unreachable"
    ]


def test_it_reports_the_deciding_step_removed():
    got = _plant("        id: decide\n", "")
    assert got == ["test: no step with `id: decide`, so nothing decides"]


# ------------------------------------------------- the inventory runs where the gate cannot reach


def inventory_problems(ci_text: str, test_text: str) -> list[str]:
    """What is wrong with WHERE the inventory runs; empty when nothing is.

    The review finding this answers: the inventory assertion used to live only in the unit suite,
    which runs inside the gated work. A pull request adding `prompts/system.md` classifies light,
    the work skips, and the assertion that would have caught it never runs -- the guard disabled by
    exactly the condition it exists to detect.
    """
    problems: list[str] = []
    blocks = jobs(ci_text)
    if UNGATED_JOB not in blocks:
        return [f"ci.yml: no `{UNGATED_JOB}` job"]
    block = blocks[UNGATED_JOB]
    if INVENTORY_CMD not in block:
        problems.append(
            f"ci.yml: {UNGATED_JOB} does not run the markdown inventory, so nothing checks it "
            "where a documentation-only change cannot switch it off"
        )
    if re.search(r"^    (if|needs):", block, re.M):
        problems.append(
            f"ci.yml: {UNGATED_JOB} has a job-level `if:` or `needs:`, so the inventory it runs "
            "can be skipped"
        )
    # The two ways a workflow can READ a decision. Not a search for "docs_only": that string is a
    # substring of `ci_docs_only.py`, so it matches this job's own command and the comment above it
    # -- a check that fires on its own subject, which is how a guard gets deleted.
    if "needs.changes" in ci_text or "steps.decide" in ci_text:
        problems.append("ci.yml reads the documentation-only decision, so it is no longer ungated")
    if INVENTORY_CMD in test_text:
        problems.append(
            "test.yml runs the inventory, where a documentation-only change skips it; it belongs "
            "in an ungated job"
        )
    return problems


def test_the_parser_sees_the_ungated_workflow():
    """The positive control for the assertions below."""
    blocks = jobs(CI_WORKFLOW.read_text())
    assert set(blocks) == {UNGATED_JOB}
    assert "markdownlint" in blocks[UNGATED_JOB]


def test_the_inventory_runs_in_an_ungated_job():
    assert inventory_problems(CI_WORKFLOW.read_text(), TEST_WORKFLOW.read_text()) == []


def _plant_inventory(which: str, old: str, new: str) -> list[str]:
    ci, tst = CI_WORKFLOW.read_text(), TEST_WORKFLOW.read_text()
    if which == "ci":
        planted = ci.replace(old, new, 1)
        assert planted != ci, f"could not plant: {old!r}"
        return inventory_problems(planted, tst)
    planted = tst.replace(old, new, 1)
    assert planted != tst, f"could not plant: {old!r}"
    return inventory_problems(ci, planted)


def test_it_reports_the_inventory_step_removed():
    got = _plant_inventory("ci", "      run: " + INVENTORY_CMD + "\n", "      run: true\n")
    assert got == [
        "ci.yml: validate does not run the markdown inventory, so nothing checks it where a "
        "documentation-only change cannot switch it off"
    ]


def test_it_reports_the_inventory_moved_into_the_gated_workflow():
    """The exact regression: back inside the work a documentation-only change skips."""
    got = _plant_inventory(
        "test", "      - run: uv run pytest\n", "      - run: " + INVENTORY_CMD + "\n"
    )
    assert got == [
        "test.yml runs the inventory, where a documentation-only change skips it; it belongs in an "
        "ungated job"
    ]


def test_it_reports_the_ungated_job_given_something_that_can_skip_it():
    for key, value in (("if", "${{ false }}"), ("needs", "[something]")):
        got = _plant_inventory("ci", "  validate:\n", f"  validate:\n    {key}: {value}\n")
        assert got == [
            "ci.yml: validate has a job-level `if:` or `needs:`, so the inventory it runs can be "
            "skipped"
        ], key


# --------------------------------------- a new .github/ markdown file must be a decision


def test_a_new_github_markdown_file_is_heavy_and_reported_as_undecided():
    """The direction to be wrong in: heavy by default, and loudly unclassified.

    `.github/` markdown is classified by exact path, so a file in neither list is one nobody has
    read. It costs a run, which is safe, and the inventory says so rather than letting it sit.
    """
    new = ".github/ISSUE_TEMPLATE/something_new.md"
    assert cdo.classify(new)[0] is False
    assert cdo.decide([new])[0] is False
    assert inv.undecided([new]) != []
    assert "in neither list" in inv.undecided([new])[0]
    # and it is not reported twice: heavy-and-not-documentation is not a wrong classification
    assert inv.unclassified([new]) == []


def test_an_allowlisted_template_is_not_reported_as_undecided():
    for path in cdo.LIGHT_DOCS:
        assert inv.undecided([path]) == [], path
        assert inv.unclassified([path]) == [], path


def test_markdown_outside_github_is_not_held_to_the_by_path_rule(repo):
    """Scoped deliberately: nobody wants to allowlist every test fixture.

    A markdown file under `tests/` is heavy and that is the end of it -- no decision is demanded,
    because both answers are not plausible there.
    """
    assert inv.undecided(["tests/fixtures/a.md", "src/oaf_kernel/notes.md"]) == []


def test_the_inventory_script_fails_and_names_an_undecided_github_file(repo):
    repo.commit(
        {
            "README.md": "r\n",
            ".github/pull_request_template.md": "p\n",
            ".github/ISSUE_TEMPLATE/bug_report.md": "b\n",
            ".github/ISSUE_TEMPLATE/feature_request.md": "f\n",
            ".github/ISSUE_TEMPLATE/kernel-release.md": "k\n",
            ".github/ISSUE_TEMPLATE/something_new.md": "n\n",
        }
    )
    rc, out = run_inventory(repo.path, repo.env)
    assert rc == 1, out
    assert "something_new.md" in out
    assert "1 undecided" in out


def test_the_inventory_script_passes_on_a_tree_whose_github_markdown_is_all_named(repo):
    repo.commit(
        {
            "README.md": "r\n",
            ".github/pull_request_template.md": "p\n",
            ".github/ISSUE_TEMPLATE/bug_report.md": "b\n",
            ".github/ISSUE_TEMPLATE/feature_request.md": "f\n",
            ".github/ISSUE_TEMPLATE/kernel-release.md": "k\n",
        }
    )
    rc, out = run_inventory(repo.path, repo.env)
    assert rc == 0, out
    assert "0 undecided" in out
