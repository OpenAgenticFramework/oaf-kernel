# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeGitHub`` (oaf-kernel#124): the slice 2 subset of the fake forge.

The git tests drive the real ``git`` client against ``serve()``, because what is being checked is
what a box's git sees: a token reaching one repository, and ``git http-backend`` refusing a
non-fast-forward push and a deletion. The API tests go through ``httpx.ASGITransport``, the other
way in. Every token is planted.
"""

import base64
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from oaf_kernel.testing.fake_github import FakeGitHub

TOKEN = "ghp_plantedFakeGitHubToken0123456789abcd"
OTHER_TOKEN = "ghp_plantedOtherToken0123456789abcdefgh"


def _env(home: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Box",
        "GIT_AUTHOR_EMAIL": "box@oaf.test",
        "GIT_COMMITTER_NAME": "Box",
        "GIT_COMMITTER_EMAIL": "box@oaf.test",
        "LC_ALL": "C",
    }


def _git(cwd: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=cwd, env=_env(cwd), capture_output=True, text=True, check=check
    )


@pytest.fixture
def forge() -> Iterator[FakeGitHub]:
    fake = FakeGitHub()
    fake.add_repository("acme/demo", files={"README.md": "# demo\n", "src/app.py": "print(1)\n"})
    fake.add_repository("acme/other")
    fake.add_token(TOKEN, ["acme/demo"])
    fake.add_token(OTHER_TOKEN, ["acme/other"])
    yield fake
    fake.close()


def _remote(url: str, repo: str, token: str = TOKEN) -> str:
    host = url.removeprefix("http://")
    return f"http://x-access-token:{token}@{host}/{repo}.git"


def _client(fake: FakeGitHub) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=fake), base_url="https://api.github.test"
    )


def _bearer(token: str = TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _basic(token: str = TOKEN, user: str = "x-access-token") -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()}


async def test_fake_github_token_only_reaches_its_repository(
    forge: FakeGitHub, tmp_path: Path
) -> None:
    async with _client(forge) as api:
        assert (await api.get("/repos/acme/demo", headers=_bearer())).status_code == 200
        # Another repository, existing or not, is 404 to this token, as GitHub answers.
        assert (await api.get("/repos/acme/other", headers=_bearer())).status_code == 404
        assert (await api.get("/repos/acme/missing", headers=_bearer())).status_code == 404
        assert (await api.get("/repos/acme/other/pulls", headers=_bearer())).status_code == 404
        # No token, or an unknown one, is 401.
        assert (await api.get("/repos/acme/demo")).status_code == 401
        assert (await api.get("/repos/acme/demo", headers=_bearer("nope"))).status_code == 401
        refs = "/acme/demo.git/info/refs?service=git-upload-pack"
        assert (await api.get(refs, headers=_basic())).status_code == 200
        other = "/acme/other.git/info/refs?service=git-upload-pack"
        assert (await api.get(other, headers=_basic())).status_code == 404
        assert (await api.get(refs)).status_code == 401
        assert (await api.get(refs, headers=_bearer())).status_code == 401  # git takes Basic
        assert (await api.get(refs, headers=_basic(user="someone"))).status_code == 401
        archive = "/acme/demo.git/info/refs?service=git-upload-archive"
        assert (await api.get(archive, headers=_basic())).status_code == 403

    with forge.serve() as url:
        mine = _git(tmp_path, "ls-remote", _remote(url, "acme/demo"), check=False)
        assert mine.returncode == 0 and "refs/heads/main" in mine.stdout
        theirs = _git(tmp_path, "ls-remote", _remote(url, "acme/other"), check=False)
        assert theirs.returncode != 0
        clone = _git(tmp_path, "clone", "-q", _remote(url, "acme/other"), "x", check=False)
        assert clone.returncode != 0 and not (tmp_path / "x" / ".git").exists()


async def test_fake_github_non_fast_forward_and_deletion_rejected(
    forge: FakeGitHub, tmp_path: Path
) -> None:
    with forge.serve() as url:
        _git(tmp_path, "clone", "-q", "--depth", "50", _remote(url, "acme/demo"), "repo")
        work = tmp_path / "repo"
        assert (work / "src" / "app.py").read_text() == "print(1)\n"
        _git(work, "checkout", "-q", "-b", "oaf/run-abcd1234")
        (work / "NOTES.md").write_text("first\n")
        _git(work, "add", "NOTES.md")
        _git(work, "commit", "-q", "-m", "first")
        _git(work, "push", "-q", "origin", "oaf/run-abcd1234")
        pushed = forge.branches("acme/demo")
        assert set(pushed) == {"main", "oaf/run-abcd1234"}

        # Rewrite the pushed commit and force it: the server refuses the non-fast-forward.
        (work / "NOTES.md").write_text("rewritten\n")
        _git(work, "commit", "-q", "--amend", "-am", "rewritten")
        forced = _git(work, "push", "--force", "origin", "oaf/run-abcd1234", check=False)
        assert forced.returncode != 0
        # Delete the branch: refused too.
        deleted = _git(work, "push", "origin", ":oaf/run-abcd1234", check=False)
        assert deleted.returncode != 0
        assert forge.branches("acme/demo") == pushed

        # The control: a fast-forward on the same branch is accepted, even sent with --force.
        _git(work, "reset", "-q", "--hard", pushed["oaf/run-abcd1234"])
        (work / "MORE.md").write_text("more\n")
        _git(work, "add", "MORE.md")
        _git(work, "commit", "-q", "-m", "more")
        _git(work, "push", "-q", "--force", "origin", "oaf/run-abcd1234")
        assert forge.branches("acme/demo")["oaf/run-abcd1234"] != pushed["oaf/run-abcd1234"]
        assert forge.branches("acme/demo")["main"] == pushed["main"]


def _push_branch(forge: FakeGitHub, tmp_path: Path, branch: str, *, commit: bool = True) -> None:
    with forge.serve() as url:
        _git(tmp_path, "clone", "-q", _remote(url, "acme/demo"), "repo")
        work = tmp_path / "repo"
        _git(work, "checkout", "-q", "-b", branch)
        if commit:
            (work / "CHANGE.md").write_text("change\n")
            _git(work, "add", "CHANGE.md")
            _git(work, "commit", "-q", "-m", "change")
        _git(work, "push", "-q", "origin", branch)


async def test_pull_requests_are_created_listed_and_validated(
    forge: FakeGitHub, tmp_path: Path
) -> None:
    _push_branch(forge, tmp_path, "oaf/run-abcd1234")
    body = {"title": "Add change", "head": "oaf/run-abcd1234", "base": "main", "body": "Why."}
    async with _client(forge) as api:
        empty = await api.get(
            "/repos/acme/demo/pulls",
            params={"head": "acme:oaf/run-abcd1234", "state": "open"},
            headers=_bearer(),
        )
        assert (empty.status_code, empty.json()) == (200, [])
        created = await api.post("/repos/acme/demo/pulls", json=body, headers=_bearer())
        assert created.status_code == 201
        pr = created.json()
        assert (pr["number"], pr["state"], pr["head"]["ref"], pr["base"]["ref"]) == (
            1,
            "open",
            "oaf/run-abcd1234",
            "main",
        )
        assert pr["html_url"] == "https://github.com/acme/demo/pull/1"
        found = await api.get(
            "/repos/acme/demo/pulls",
            params={"head": "acme:oaf/run-abcd1234", "state": "open"},
            headers=_bearer(),
        )
        assert [p["number"] for p in found.json()] == [1]
        again = await api.post("/repos/acme/demo/pulls", json=body, headers=_bearer())
        assert again.status_code == 422
        missing = {**body, "head": "oaf/run-nothere"}
        refused = await api.post("/repos/acme/demo/pulls", json=missing, headers=_bearer())
        assert refused.status_code == 422
    assert [p["number"] for p in forge.pull_requests("acme/demo")] == [1]
    assert forge.pull_requests("acme/other") == []


async def test_a_branch_with_no_commits_beyond_base_is_refused(
    forge: FakeGitHub, tmp_path: Path
) -> None:
    _push_branch(forge, tmp_path, "oaf/run-00000000", commit=False)
    body = {"title": "Nothing", "head": "oaf/run-00000000", "base": "main"}
    async with _client(forge) as api:
        refused = await api.post("/repos/acme/demo/pulls", json=body, headers=_bearer())
    assert refused.status_code == 422
    assert forge.pull_requests("acme/demo") == []


async def test_fail_next_refuses_before_or_loses_the_answer_after(
    forge: FakeGitHub, tmp_path: Path
) -> None:
    _push_branch(forge, tmp_path, "oaf/run-abcd1234")
    body = {"title": "Add change", "head": "acme:oaf/run-abcd1234", "base": "main"}
    path = "/repos/acme/demo/pulls"
    async with _client(forge) as api:
        forge.fail_next(path, 502)
        before = await api.post(path, json=body, headers=_bearer())
        assert before.status_code == 502 and forge.pull_requests("acme/demo") == []
        forge.fail_next(path, 502, after=True)
        lost = await api.post(path, json=body, headers=_bearer())
        assert lost.status_code == 502
        assert [p["number"] for p in forge.pull_requests("acme/demo")] == [1]  # it was created
        listed = await api.get(path, params={"head": "acme:oaf/run-abcd1234"}, headers=_bearer())
        assert [p["number"] for p in listed.json()] == [1]  # only once: the next call is normal


@pytest.mark.parametrize("body", [b"[]", b"null", b"1", b'"x"', b"{not json"])
async def test_a_pull_request_body_that_is_not_an_object_is_refused(
    forge: FakeGitHub, body: bytes
) -> None:
    async with _client(forge) as api:
        answer = await api.post(
            "/repos/acme/demo/pulls",
            content=body,
            headers={**_bearer(), "content-type": "application/json"},
        )
    assert (answer.status_code, answer.json()) == (400, {"message": "Problems parsing JSON"})
    assert forge.pull_requests("acme/demo") == []


# --- slices 3 and 4: the reviewer's surface (oaf-kernel#131) ----------------------------------

AUTHOR_TOKEN = "ghp_plantedAuthorToken0123456789abcdefgh"
REVIEWER_TOKEN = "ghp_plantedReviewerToken0123456789abcdef"


@pytest.fixture
def review_forge() -> Iterator[FakeGitHub]:
    fake = FakeGitHub()
    fake.add_repository(
        "acme/demo",
        files={"README.md": "# demo\n", "src/app.py": "print(1)\n", "old.txt": "gone\n"},
    )
    fake.add_repository("acme/other")
    fake.add_token(AUTHOR_TOKEN, ["acme/demo"], login="oaf-author")
    fake.add_token(REVIEWER_TOKEN, ["acme/demo"], login="oaf-reviewer")
    fake.add_token(OTHER_TOKEN, ["acme/other"], login="stranger")
    yield fake
    fake.close()


async def test_get_user_answers_the_tokens_login(review_forge: FakeGitHub) -> None:
    async with _client(review_forge) as api:
        me = await api.get("/user", headers=_bearer(REVIEWER_TOKEN))
        assert (me.status_code, me.json()["login"]) == (200, "oaf-reviewer")
        assert (await api.get("/user", headers=_bearer(AUTHOR_TOKEN))).json()["login"] == (
            "oaf-author"
        )
        assert (await api.get("/user", headers=_bearer("ghp_unknown"))).status_code == 401
        assert (await api.get("/user")).status_code == 401


async def test_pull_request_files_are_the_real_diff_with_binary_files_unpatched(
    review_forge: FakeGitHub, tmp_path: Path
) -> None:
    with review_forge.serve() as url:
        _git(tmp_path, "clone", "-q", _remote(url, "acme/demo", AUTHOR_TOKEN), "repo")
        work = tmp_path / "repo"
        _git(work, "checkout", "-q", "-b", "oaf/run-files")
        (work / "src" / "app.py").write_text("print(2)\nprint(3)\n")
        (work / "NEW.md").write_text("new\n")
        (work / "logo.bin").write_bytes(b"\x00\xff\x00binary\x00")
        _git(work, "rm", "-q", "old.txt")
        _git(work, "add", "-A")
        _git(work, "commit", "-q", "-m", "change")
        _git(work, "push", "-q", "origin", "oaf/run-files")
    body = {"title": "Files", "head": "oaf/run-files", "base": "main"}
    async with _client(review_forge) as api:
        created = await api.post("/repos/acme/demo/pulls", json=body, headers=_bearer(AUTHOR_TOKEN))
        assert created.json()["user"]["login"] == "oaf-author"
        number = created.json()["number"]
        listed = await api.get(
            f"/repos/acme/demo/pulls/{number}/files",
            params={"per_page": "100", "page": "1"},
            headers=_bearer(REVIEWER_TOKEN),
        )
    assert listed.status_code == 200
    files = {f["filename"]: f for f in listed.json()}
    assert set(files) == {"src/app.py", "NEW.md", "logo.bin", "old.txt"}
    assert (files["NEW.md"]["status"], files["old.txt"]["status"]) == ("added", "removed")
    app = files["src/app.py"]
    assert (app["status"], app["additions"], app["deletions"]) == ("modified", 2, 1)
    assert app["patch"].startswith("@@") and "+print(3)" in app["patch"]
    binary = files["logo.bin"]
    assert "patch" not in binary  # GitHub omits the key for a binary file
    assert (binary["status"], binary["additions"], binary["deletions"]) == ("added", 0, 0)


async def test_files_and_reviews_are_paged_in_order(review_forge: FakeGitHub) -> None:
    planted = [
        {"filename": f"f{i:04d}.txt", "status": "added", "additions": 1, "deletions": 0}
        | ({"patch": f"@@ -0,0 +1 @@\n+{i}"} if i % 7 else {})
        for i in range(3500)
    ]
    number = review_forge.add_pull_request("acme/demo", author="oaf-author", files=planted)
    for i in range(250):
        review_forge.add_review("acme/demo", number, login=f"user{i}", body=f"review {i}")
    files_path = f"/repos/acme/demo/pulls/{number}/files"
    reviews_path = f"/repos/acme/demo/pulls/{number}/reviews"
    async with _client(review_forge) as api:

        async def page(path: str, **params: str) -> list[dict[str, object]]:
            answer = await api.get(path, params=params, headers=_bearer(REVIEWER_TOKEN))
            assert answer.status_code == 200
            result: list[dict[str, object]] = answer.json()
            return result

        assert len(await page(files_path)) == 30  # GitHub's default page
        first = await page(files_path, per_page="100", page="1")
        assert [f["filename"] for f in first] == [f"f{i:04d}.txt" for i in range(100)]
        assert "patch" not in first[0] and "patch" in first[1]
        assert len(await page(files_path, per_page="500")) == 100  # clamped to 100
        assert len(await page(files_path, per_page="100", page="30")) == 100
        assert await page(files_path, per_page="100", page="31") == []  # 3,000 at most
        reviews = [
            r for n in (1, 2, 3) for r in await page(reviews_path, per_page="100", page=str(n))
        ]
        assert [r["body"] for r in reviews] == [f"review {i}" for i in range(250)]
        assert len({r["id"] for r in reviews}) == 250
        bad = await api.get(files_path, params={"page": "x"}, headers=_bearer(REVIEWER_TOKEN))
        assert bad.status_code == 422


async def test_reviews_take_three_events_and_refuse_the_authors_approval(
    review_forge: FakeGitHub,
) -> None:
    number = review_forge.add_pull_request("acme/demo", author="oaf-author")
    path = f"/repos/acme/demo/pulls/{number}/reviews"
    async with _client(review_forge) as api:

        async def post(token: str, payload: object) -> httpx.Response:
            return await api.post(path, json=payload, headers=_bearer(token))

        # The author may comment, never approve or request changes, as GitHub answers.
        for event in ("APPROVE", "REQUEST_CHANGES"):
            refused = await post(AUTHOR_TOKEN, {"event": event, "body": "mine"})
            assert refused.status_code == 422, event
        assert review_forge.reviews("acme/demo", number) == []
        own = await post(AUTHOR_TOKEN, {"event": "COMMENT", "body": "Verdict: approve\n\nok"})
        assert own.status_code == 200
        assert (own.json()["state"], own.json()["user"]["login"]) == ("COMMENTED", "oaf-author")
        # Another login takes all three.
        states = []
        for event in ("APPROVE", "REQUEST_CHANGES", "COMMENT"):
            made = await post(REVIEWER_TOKEN, {"event": event, "body": f"{event} body"})
            assert made.status_code == 200, event
            states.append(made.json()["state"])
        assert states == ["APPROVED", "CHANGES_REQUESTED", "COMMENTED"]
        stored = review_forge.reviews("acme/demo", number)
        assert [r["user"]["login"] for r in stored] == ["oaf-author"] + ["oaf-reviewer"] * 3
        made_json = made.json()
        assert made_json["html_url"].endswith(f"#pullrequestreview-{made_json['id']}")
        # Refusals that store nothing.
        for payload in (
            {"body": "no event"},
            {"event": "DISMISS", "body": "x"},
            {"event": "COMMENT"},
            {"event": "REQUEST_CHANGES", "body": ""},
        ):
            assert (await post(REVIEWER_TOKEN, payload)).status_code == 422, payload
        assert (await post(REVIEWER_TOKEN, [])).status_code == 400
        assert len(review_forge.reviews("acme/demo", number)) == 4
        # A pull request that does not exist, and another repository's token, are 404.
        missing = await api.post(
            "/repos/acme/demo/pulls/999/reviews",
            json={"event": "COMMENT", "body": "x"},
            headers=_bearer(REVIEWER_TOKEN),
        )
        assert missing.status_code == 404
        assert (await post(OTHER_TOKEN, {"event": "COMMENT", "body": "x"})).status_code == 404
        listed = await api.get(path, headers=_bearer(OTHER_TOKEN))
        assert listed.status_code == 404


async def test_fail_next_by_method_loses_only_the_post(review_forge: FakeGitHub) -> None:
    number = review_forge.add_pull_request("acme/demo", author="oaf-author")
    path = f"/repos/acme/demo/pulls/{number}/reviews"
    review_forge.fail_next(path, 502, after=True, method="POST")
    async with _client(review_forge) as api:
        listed = await api.get(path, headers=_bearer(REVIEWER_TOKEN))
        assert (listed.status_code, listed.json()) == (200, [])  # the GET passes
        lost = await api.post(
            path, json={"event": "COMMENT", "body": "b"}, headers=_bearer(REVIEWER_TOKEN)
        )
        assert lost.status_code == 502
        again = await api.get(path, headers=_bearer(REVIEWER_TOKEN))
        assert [r["body"] for r in again.json()] == ["b"]  # it was created
