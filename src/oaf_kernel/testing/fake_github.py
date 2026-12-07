# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeGitHub``: the slice 2 subset of phase 6 Task 0b's fake forge (oaf-kernel#124; S10).

A bare-repository store behind the two GitHub surfaces a slice 2 run reaches through the broker:

* **the REST API subset** — ``GET /repos/{owner}/{name}``, ``GET /repos/{owner}/{name}/pulls``
  (``head``, ``state``) and ``POST /repos/{owner}/{name}/pulls``, under ``Authorization: Bearer
  <token>``;
* **git smart HTTP** — ``GET /{owner}/{name}.git/info/refs?service=…``, ``POST …/git-upload-pack``
  and ``POST …/git-receive-pack``, served by ``git http-backend`` with
  ``receive.denyNonFastForwards=true`` and ``receive.denyDeletes=true``, under ``Authorization:
  Basic base64("x-access-token:<token>")``, as GitHub takes a token over git.

**Slices 3 and 4** (oaf-kernel#131; M05 *Slices 3 and 4 additions*) add what a reviewer run
reaches:

* ``GET /user``: the token's own ``login`` (``add_token(..., login=)``);
* ``GET /repos/{owner}/{name}/pulls/{number}/files``: paged (``per_page`` up to 100, default 30;
  ``page`` from 1), at most 3,000 files as GitHub lists. By default the files are the pull
  request's real diff (``base...head``, renames off): ``status`` ``added``, ``removed`` or
  ``modified``, a binary file with ``additions`` and ``deletions`` 0 and **no ``patch`` key**, as
  GitHub omits it. ``set_pull_files`` replaces them with planted entries, for volume and size;
* ``GET …/pulls/{number}/reviews``: paged the same way, in creation order;
* ``POST …/pulls/{number}/reviews`` with ``event`` ``APPROVE``, ``REQUEST_CHANGES`` or
  ``COMMENT``: a submitted review by the token's login. **``APPROVE`` or ``REQUEST_CHANGES`` by
  the pull request's author is 422**, as GitHub refuses them; ``REQUEST_CHANGES`` and ``COMMENT``
  need a body. A pull request opened through ``POST …/pulls`` is authored by the token's login.

Controls for them: ``add_pull_request`` (a pull request with no git behind it, for tests that
only read files and reviews), ``set_pull_files``, ``add_review`` (another user's review, a forged
marker included), ``reviews(repo, number)``, and ``fail_next(path, status, method=)``.

A token reaches only the repositories it was added for: any other repository, existing or not,
answers **404**, as GitHub does, so a token is no oracle for what exists. A missing or unknown
token answers 401.

It is one request handler (``handle``) with two ways in: ``FakeGitHub`` is an **ASGI app** (for
``httpx.ASGITransport`` and for a stub service that serves it), and ``serve()`` runs it on a local
port in a thread, which is what a real ``git`` client needs. Controls: ``add_repository``,
``add_token``, ``pull_requests(repo)``, ``branches(repo)`` and ``fail_next(path, status)``.

Deferred to phase 6 Task 0b: the GitHub App side (``/app/installations/{id}/access_tokens`` and the
JWT check, ``DELETE /installation/token``, token expiry), issues, comments, labels, review comments
and pending reviews, and ``push_as_someone_else``.

Every repository is created with a fixed author and date, so two runs produce the same commit ids.
Needs ``git`` on ``PATH``.
"""

import asyncio
import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

__all__ = ["FakeGitHub", "FakeResponse"]

_PART = r"[A-Za-z0-9_.-]{1,100}"
_REPO_API = re.compile(rf"^/repos/({_PART})/({_PART})(/pulls)?$")
_PULL_PART = re.compile(rf"^/repos/({_PART})/({_PART})/pulls/([1-9][0-9]{{0,9}})/(files|reviews)$")
_REVIEW_STATES = {
    "APPROVE": "APPROVED",
    "REQUEST_CHANGES": "CHANGES_REQUESTED",
    "COMMENT": "COMMENTED",
}
#: GitHub's own paging: 30 a page unless asked, at most 100; and at most 3,000 files listed.
_DEFAULT_PER_PAGE = 30
_MAX_PER_PAGE = 100
_MAX_LISTED_FILES = 3000
_DEFAULT_LOGIN = "oaf-fake-bot"
_REPO_GIT = re.compile(rf"^/({_PART})/({_PART})\.git/(info/refs|git-upload-pack|git-receive-pack)$")
_GIT_SERVICES = frozenset({"git-upload-pack", "git-receive-pack"})
_IDENTITY = {
    "GIT_AUTHOR_NAME": "Fake GitHub",
    "GIT_AUTHOR_EMAIL": "fake@github.test",
    "GIT_COMMITTER_NAME": "Fake GitHub",
    "GIT_COMMITTER_EMAIL": "fake@github.test",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}


@dataclass(frozen=True)
class FakeResponse:
    status: int
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""

    def json(self) -> Any:
        return json.loads(self.body)


def _json(status: int, data: Any) -> FakeResponse:
    body = json.dumps(data).encode()
    return FakeResponse(status, (("content-type", "application/json; charset=utf-8"),), body)


def _message(status: int, message: str) -> FakeResponse:
    return _json(status, {"message": message})


_NOT_FOUND = _message(404, "Not Found")
_BAD_CREDENTIALS = _message(401, "Bad credentials")


@dataclass
class _Repository:
    owner: str
    name: str
    path: Path
    default_branch: str
    pulls: list[dict[str, Any]] = field(default_factory=list)
    #: Planted files per pull request number (``set_pull_files``); absent: the real diff.
    files: dict[int, list[dict[str, Any]]] = field(default_factory=dict)
    reviews: dict[int, list[dict[str, Any]]] = field(default_factory=dict)

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"


class FakeGitHub:
    """The fake forge. ``base_url`` is what pull request links are built from; ``serve()`` and
    ``url`` do not change it, so a link reads the same whichever way the fake is reached."""

    def __init__(self, *, base_url: str = "https://github.com", root: Path | None = None) -> None:
        if shutil.which("git") is None:
            raise RuntimeError("FakeGitHub needs git on PATH")
        self.base_url = base_url.rstrip("/")
        self._own_root = root is None
        self.root = Path(tempfile.mkdtemp(prefix="fake-github-")) if root is None else root
        self._repos: dict[str, _Repository] = {}
        self._tokens: dict[str, frozenset[str]] = {}
        self._logins: dict[str, str] = {}
        self._fail: dict[str, tuple[int, bool, str | None]] = {}
        self._lock = threading.RLock()
        self._next_number = 1
        self._next_review_id = 1
        self._next_user_id = 1
        #: Every request handled, as ``(method, path)``, in order.
        self.requests: list[tuple[str, str]] = []

    # --- controls --------------------------------------------------------------------------

    def add_repository(
        self,
        full_name: str,
        *,
        default_branch: str = "main",
        files: Mapping[str, str] | None = None,
    ) -> None:
        """A bare repository with one commit on ``default_branch`` holding ``files`` (a README by
        default)."""
        owner, _, name = full_name.partition("/")
        if not (re.fullmatch(_PART, owner) and re.fullmatch(_PART, name)):
            raise ValueError("a repository is owner/name")
        path = self.root / owner / f"{name}.git"
        path.parent.mkdir(parents=True, exist_ok=True)
        self._git("init", "--bare", "-q", f"--initial-branch={default_branch}", str(path))
        for key, value in (
            ("http.receivepack", "true"),
            ("receive.denyNonFastForwards", "true"),
            ("receive.denyDeletes", "true"),
            ("uploadpack.allowFilter", "true"),
        ):
            self._git("--git-dir", str(path), "config", key, value)
        with tempfile.TemporaryDirectory(prefix="fake-github-work-") as work:
            for rel, text in (files or {"README.md": f"# {name}\n"}).items():
                target = Path(work) / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text)
            tree = ("--git-dir", str(path), "--work-tree", work)
            self._git(*tree, "add", "-A")
            self._git(*tree, "commit", "-q", "-m", "Initial commit")
        (path / "index").unlink(missing_ok=True)
        with self._lock:
            self._repos[full_name.lower()] = _Repository(owner, name, path, default_branch)

    def add_token(
        self, token: str, repositories: Iterable[str], *, login: str = _DEFAULT_LOGIN
    ) -> None:
        """A token that reaches exactly ``repositories``, acting as ``login`` (``GET /user``, the
        author of what it creates)."""
        with self._lock:
            self._tokens[token] = frozenset(r.lower() for r in repositories)
            self._logins[token] = login

    def add_pull_request(
        self,
        repo: str,
        *,
        author: str,
        title: str = "Planted pull request",
        files: Iterable[Mapping[str, Any]] | None = None,
    ) -> int:
        """An open pull request by ``author`` with no git behind it (head and base both the
        default branch), for a test that only reads its files and reviews; its number. ``files``
        as ``set_pull_files`` takes them; none by default."""
        with self._lock:
            target = self._repo(repo)
            number = self._next_number
            self._next_number += 1
            ref = target.default_branch
            target.pulls.append(
                {
                    "number": number,
                    "state": "open",
                    "title": title,
                    "body": "",
                    "user": {"login": author},
                    "html_url": f"{self.base_url}/{target.full_name}/pull/{number}",
                    "url": f"https://api.github.com/repos/{target.full_name}/pulls/{number}",
                    "head": {"ref": ref, "label": f"{target.owner}:{ref}", "sha": None},
                    "base": {"ref": ref, "label": f"{target.owner}:{ref}", "sha": None},
                }
            )
            target.files[number] = [_file_entry(f) for f in (files or ())]
            target.reviews[number] = []
        return number

    def set_pull_files(self, repo: str, number: int, files: Iterable[Mapping[str, Any]]) -> None:
        """Replace what ``…/pulls/{number}/files`` lists with planted entries: each has
        ``filename``, ``status``, ``additions`` and ``deletions``, and ``patch`` unless it stands
        for a binary or very large file, whose entry then carries no ``patch`` key."""
        with self._lock:
            target = self._repo(repo)
            self._pull(target, number)
            target.files[number] = [_file_entry(f) for f in files]

    def add_review(
        self, repo: str, number: int, *, login: str, body: str, state: str = "COMMENTED"
    ) -> int:
        """A submitted review by ``login``, appended after the existing ones; its id. For another
        user's review, a forged run marker included."""
        with self._lock:
            target = self._repo(repo)
            pr = self._pull(target, number)
            review_id: int = self._append_review(target, pr, login, body, state)["id"]
            return review_id

    def reviews(self, repo: str, number: int) -> list[dict[str, Any]]:
        """Every review of the pull request, in creation order, as the API returns them."""
        with self._lock:
            target = self._repo(repo)
            self._pull(target, number)
            return [dict(r) for r in target.reviews.get(number, [])]

    def pull_requests(self, repo: str) -> list[dict[str, Any]]:
        """Every pull request of ``repo``, open or not, as the API returns them."""
        with self._lock:
            return [dict(pr) for pr in self._repo(repo).pulls]

    def branches(self, repo: str) -> dict[str, str]:
        """``{branch: commit id}`` of ``repo``, read from the bare repository."""
        out = self._git(
            "--git-dir",
            str(self._repo(repo).path),
            "for-each-ref",
            "--format=%(refname:strip=2) %(objectname)",
            "refs/heads",
        )
        return dict(line.split(" ", 1) for line in out.splitlines() if line)

    def tags(self, repo: str) -> list[str]:
        out = self._git("--git-dir", str(self._repo(repo).path), "tag", "--list")
        return [line for line in out.splitlines() if line]

    def fail_next(
        self, path: str, status: int, *, after: bool = False, method: str | None = None
    ) -> None:
        """The next request for ``path`` (no query) answers ``status`` with a GitHub-shaped body.

        ``after=False`` (the default): the request is refused before it does anything.
        ``after=True``: the request is carried out and **its answer is lost** — the case of a pull
        request or a review created whose response never reached the caller. ``method``, when
        given, limits it to requests of that method (a ``GET`` of the same path passes)."""
        with self._lock:
            self._fail[path] = (status, after, method)

    def close(self) -> None:
        if self._own_root:
            shutil.rmtree(self.root, ignore_errors=True)

    # --- the handler -----------------------------------------------------------------------

    def handle(
        self, method: str, target: str, headers: Mapping[str, str], body: bytes = b""
    ) -> FakeResponse:
        """One request. ``target`` is the path and query; ``headers`` are matched by lower-case
        name."""
        lowered = {k.lower(): v for k, v in headers.items()}
        parts = urlsplit(target)
        path = parts.path
        with self._lock:
            self.requests.append((method, path))
            failure = self._fail.get(path)
            if failure is not None and failure[2] not in (None, method):
                failure = None
            if failure is not None:
                del self._fail[path]
        if failure is not None and not failure[1]:
            return _message(failure[0], "Injected failure")
        response = self._route(method, path, parts.query, lowered, body)
        if failure is not None:
            return _message(failure[0], "Injected failure")
        return response

    def _route(
        self, method: str, path: str, query: str, headers: dict[str, str], body: bytes
    ) -> FakeResponse:
        if path == "/user":
            token = self._bearer(headers.get("authorization", ""))
            if token is None:
                return _BAD_CREDENTIALS
            return self._user(token) if method == "GET" else _NOT_FOUND
        if match := _PULL_PART.match(path):
            token = self._bearer(headers.get("authorization", ""))
            if token is None:
                return _BAD_CREDENTIALS
            repo = self._reachable(token, f"{match[1]}/{match[2]}")
            if repo is None:
                return _NOT_FOUND
            number, part = int(match[3]), match[4]
            with self._lock:
                pr = next((p for p in repo.pulls if p["number"] == number), None)
            if pr is None:
                return _NOT_FOUND
            if part == "files" and method == "GET":
                return self._list_files(repo, pr, query)
            if part == "reviews" and method == "GET":
                return self._list_reviews(repo, number, query)
            if part == "reviews" and method == "POST":
                return self._create_review(repo, pr, token, body)
            return _NOT_FOUND
        if match := _REPO_API.match(path):
            token = self._bearer(headers.get("authorization", ""))
            if token is None:
                return _BAD_CREDENTIALS
            repo = self._reachable(token, f"{match[1]}/{match[2]}")
            if repo is None:
                return _NOT_FOUND
            if match[3] is None:
                return self._get_repo(repo) if method == "GET" else _NOT_FOUND
            if method == "GET":
                return self._list_pulls(repo, query)
            if method == "POST":
                return self._create_pull(repo, token, body)
            return _NOT_FOUND
        if match := _REPO_GIT.match(path):
            token = self._basic(headers.get("authorization", ""))
            if token is None:
                return FakeResponse(401, (("www-authenticate", 'Basic realm="GitHub"'),))
            repo = self._reachable(token, f"{match[1]}/{match[2]}")
            if repo is None:
                return FakeResponse(404, (), b"Repository not found.\n")
            return self._git_http(repo, method, match[3], query, headers, body)
        return _NOT_FOUND

    # --- auth ------------------------------------------------------------------------------

    def _bearer(self, header: str) -> str | None:
        scheme, _, token = header.partition(" ")
        if scheme.lower() not in ("bearer", "token") or token not in self._tokens:
            return None
        return token

    def _basic(self, header: str) -> str | None:
        scheme, _, encoded = header.partition(" ")
        if scheme.lower() != "basic":
            return None
        try:
            user, _, token = base64.b64decode(encoded, validate=True).decode().partition(":")
        except (ValueError, UnicodeDecodeError):
            return None
        if user != "x-access-token" or token not in self._tokens:
            return None
        return token

    def _reachable(self, token: str, full_name: str) -> _Repository | None:
        key = full_name.lower()
        with self._lock:
            if key not in self._tokens.get(token, frozenset()):
                return None
            return self._repos.get(key)

    def _repo(self, full_name: str) -> _Repository:
        with self._lock:
            return self._repos[full_name.lower()]

    # --- the REST API ----------------------------------------------------------------------

    def _get_repo(self, repo: _Repository) -> FakeResponse:
        return _json(
            200,
            {
                "full_name": repo.full_name,
                "name": repo.name,
                "owner": {"login": repo.owner},
                "default_branch": repo.default_branch,
                "private": True,
                "html_url": f"{self.base_url}/{repo.full_name}",
            },
        )

    def _list_pulls(self, repo: _Repository, query: str) -> FakeResponse:
        params = dict(parse_qsl(query, keep_blank_values=True))
        state = params.get("state", "open")
        head = params.get("head")
        with self._lock:
            pulls = [
                dict(pr)
                for pr in repo.pulls
                if (state == "all" or pr["state"] == state)
                and (head is None or pr["head"]["label"] == head)
            ]
        return _json(200, pulls)

    def _create_pull(self, repo: _Repository, token: str, body: bytes) -> FakeResponse:
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            return _message(400, "Problems parsing JSON")
        if not isinstance(data, dict):  # valid JSON that is not an object: [] or null
            return _message(400, "Problems parsing JSON")
        title, head, base = data.get("title"), data.get("head"), data.get("base")
        if not all(isinstance(v, str) and v for v in (title, head, base)):
            return _validation("missing_field")
        assert isinstance(head, str) and isinstance(base, str)
        owner, sep, branch = head.partition(":")
        if sep and owner.lower() != repo.owner.lower():
            return _validation("invalid", "head")
        head_branch = branch if sep else head
        with self._lock:
            refs = self.branches(repo.full_name)
            if head_branch not in refs or base not in refs:
                return _validation("invalid", "head" if head_branch not in refs else "base")
            if head_branch == base:
                return _validation("invalid", "head")
            ahead = self._git(
                "--git-dir", str(repo.path), "rev-list", "--count", f"{base}..{head_branch}"
            )
            if int(ahead.strip()) == 0:
                return _validation("custom", message=f"No commits between {base} and {head_branch}")
            label = f"{repo.owner}:{head_branch}"
            if any(
                pr["state"] == "open" and pr["head"]["label"] == label and pr["base"]["ref"] == base
                for pr in repo.pulls
            ):
                return _validation("custom", message=f"A pull request already exists for {label}.")
            number = self._next_number
            self._next_number += 1
            pr = {
                "number": number,
                "state": "open",
                "title": title,
                "body": data.get("body") or "",
                "user": {"login": self._logins.get(token, _DEFAULT_LOGIN)},
                "html_url": f"{self.base_url}/{repo.full_name}/pull/{number}",
                "url": f"https://api.github.com/repos/{repo.full_name}/pulls/{number}",
                "head": {"ref": head_branch, "label": label, "sha": refs[head_branch]},
                "base": {"ref": base, "label": f"{repo.owner}:{base}", "sha": refs[base]},
            }
            repo.pulls.append(pr)
        return _json(201, dict(pr))

    # --- slices 3 and 4: the reviewer's surface ---------------------------------------------

    def _user(self, token: str) -> FakeResponse:
        login = self._logins.get(token, _DEFAULT_LOGIN)
        return _json(200, {"login": login, "type": "User", "html_url": f"{self.base_url}/{login}"})

    @staticmethod
    def _pull(repo: _Repository, number: int) -> dict[str, Any]:
        for pr in repo.pulls:
            if pr["number"] == number:
                return pr
        raise KeyError(number)

    def _list_files(self, repo: _Repository, pr: dict[str, Any], query: str) -> FakeResponse:
        page = _page(query)
        if page is None:
            return _message(422, "Validation Failed")
        with self._lock:
            planted = repo.files.get(pr["number"])
            entries = [dict(f) for f in planted] if planted is not None else None
        if entries is None:
            entries = self._diff_files(repo, pr)
        start, size = page
        return _json(200, entries[:_MAX_LISTED_FILES][start : start + size])

    def _diff_files(self, repo: _Repository, pr: dict[str, Any]) -> list[dict[str, Any]]:
        """The pull request's real diff, ``base...head`` with renames off, as GitHub lists it."""
        refs = self.branches(repo.full_name)
        head, base = refs.get(pr["head"]["ref"]), refs.get(pr["base"]["ref"])
        if head is None or base is None:
            return []
        git = ("--git-dir", str(repo.path))
        span = f"{base}...{head}"
        statuses = self._git(*git, "diff", "--no-renames", "--name-status", "-z", span).split("\0")
        counts = self._git(*git, "diff", "--no-renames", "--numstat", "-z", span).split("\0")
        status_of = dict(zip(statuses[1::2], statuses[0::2], strict=False))
        entries: list[dict[str, Any]] = []
        for record in counts:
            if not record:
                continue
            added, deleted, filename = record.split("\t", 2)
            letter = status_of.get(filename, "M")
            entry: dict[str, Any] = {
                "filename": filename,
                "status": {"A": "added", "D": "removed"}.get(letter, "modified"),
            }
            if added == "-":  # binary: GitHub lists it with no patch at all
                entry.update(additions=0, deletions=0, changes=0)
            else:
                patch = self._git(*git, "diff", "--no-renames", "--no-color", span, "--", filename)
                hunk = patch.find("\n@@")
                entry.update(
                    additions=int(added),
                    deletions=int(deleted),
                    changes=int(added) + int(deleted),
                    patch=patch[hunk + 1 :].rstrip("\n") if hunk >= 0 else "",
                )
            entries.append(entry)
        return entries

    def _list_reviews(self, repo: _Repository, number: int, query: str) -> FakeResponse:
        page = _page(query)
        if page is None:
            return _message(422, "Validation Failed")
        start, size = page
        with self._lock:
            listed = [dict(r) for r in repo.reviews.get(number, [])]
        return _json(200, listed[start : start + size])

    def _create_review(
        self, repo: _Repository, pr: dict[str, Any], token: str, body: bytes
    ) -> FakeResponse:
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            return _message(400, "Problems parsing JSON")
        if not isinstance(data, dict):
            return _message(400, "Problems parsing JSON")
        event, text = data.get("event"), data.get("body")
        if event not in _REVIEW_STATES:
            return _review_validation("event must be APPROVE, REQUEST_CHANGES or COMMENT")
        if text is not None and not isinstance(text, str):
            return _message(400, "Problems parsing JSON")
        if event in ("REQUEST_CHANGES", "COMMENT") and not text:
            return _review_validation(f"Body is required when using {event}")
        login = self._logins.get(token, _DEFAULT_LOGIN)
        if event != "COMMENT" and pr.get("user", {}).get("login") == login:
            what = "approve" if event == "APPROVE" else "request changes on"
            return _review_validation(f"Can not {what} your own pull request")
        with self._lock:
            review = self._append_review(repo, pr, login, text or "", _REVIEW_STATES[event])
        return _json(200, dict(review))

    def _append_review(
        self, repo: _Repository, pr: dict[str, Any], login: str, body: str, state: str
    ) -> dict[str, Any]:
        review_id = self._next_review_id
        self._next_review_id += 1
        number = pr["number"]
        review = {
            "id": review_id,
            "user": {"login": login},
            "body": body,
            "state": state,
            "html_url": (
                f"{self.base_url}/{repo.full_name}/pull/{number}#pullrequestreview-{review_id}"
            ),
            "pull_request_url": pr["url"],
            "commit_id": pr["head"]["sha"],
        }
        repo.reviews.setdefault(number, []).append(review)
        return review

    # --- git smart HTTP --------------------------------------------------------------------

    def _git_http(
        self,
        repo: _Repository,
        method: str,
        endpoint: str,
        query: str,
        headers: dict[str, str],
        body: bytes,
    ) -> FakeResponse:
        if endpoint == "info/refs":
            services = [v for k, v in parse_qsl(query, keep_blank_values=True) if k == "service"]
            if method != "GET" or len(services) != 1 or services[0] not in _GIT_SERVICES:
                return FakeResponse(403, (), b"Forbidden\n")
        elif method != "POST":
            return FakeResponse(405)
        env = {
            **self._clean_env(),
            "GIT_PROJECT_ROOT": str(self.root),
            "GIT_HTTP_EXPORT_ALL": "1",
            "PATH_INFO": f"/{repo.owner}/{repo.name}.git/{endpoint}",
            "REQUEST_METHOD": method,
            "QUERY_STRING": query,
            "CONTENT_TYPE": headers.get("content-type", ""),
            "CONTENT_LENGTH": str(len(body)),
            "REMOTE_USER": "x-access-token",
            "REMOTE_ADDR": "127.0.0.1",
        }
        if encoding := headers.get("content-encoding"):
            env["HTTP_CONTENT_ENCODING"] = encoding
        if protocol := headers.get("git-protocol"):
            env["GIT_PROTOCOL"] = protocol
        done = subprocess.run(
            ["git", "http-backend"], input=body, env=env, capture_output=True, check=False
        )
        return _parse_cgi(done.stdout)

    # --- git -------------------------------------------------------------------------------

    def _clean_env(self) -> dict[str, str]:
        """No user or system git configuration reaches the fake's repositories."""
        return {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "LC_ALL": "C",
            **_IDENTITY,
        }

    def _git(self, *args: str) -> str:
        done = subprocess.run(
            ["git", *args], env=self._clean_env(), capture_output=True, text=True, check=False
        )
        if done.returncode != 0:
            raise RuntimeError(f"git {args[0]} failed: {done.stderr.strip()}")
        return done.stdout

    # --- ASGI ------------------------------------------------------------------------------

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        chunks: list[bytes] = []
        while True:
            message = await receive()
            chunks.append(message.get("body", b""))
            if not message.get("more_body"):
                break
        target = scope["path"]
        if scope.get("query_string"):
            target += "?" + scope["query_string"].decode("latin-1")
        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        response = await asyncio.to_thread(
            self.handle, scope["method"], target, headers, b"".join(chunks)
        )
        await send(
            {
                "type": "http.response.start",
                "status": response.status,
                "headers": [
                    (k.encode("latin-1"), v.encode("latin-1"))
                    for k, v in (*response.headers, ("content-length", str(len(response.body))))
                ],
            }
        )
        await send({"type": "http.response.body", "body": response.body})

    # --- a local server --------------------------------------------------------------------

    @contextmanager
    def serve(self) -> Iterator[str]:
        """Serve on ``127.0.0.1`` on a free port, in a thread, for as long as the block runs;
        yields the base URL (``http://127.0.0.1:<port>``)."""
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _any(self) -> None:
                body = self._body()
                response = fake.handle(self.command, self.path, dict(self.headers.items()), body)
                self.send_response(response.status)
                for name, value in response.headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(response.body)))
                self.end_headers()
                self.wfile.write(response.body)

            def _body(self) -> bytes:
                if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                    chunks: list[bytes] = []
                    while True:
                        size = int(self.rfile.readline().split(b";")[0].strip(), 16)
                        if size == 0:
                            while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                                pass
                            return b"".join(chunks)
                        chunks.append(self.rfile.read(size))
                        self.rfile.readline()
                return self.rfile.read(int(self.headers.get("Content-Length") or 0))

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _any

            def log_message(self, format: str, *args: Any) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_address[1]}"
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def _validation(code: str, field_name: str | None = None, *, message: str = "") -> FakeResponse:
    error: dict[str, Any] = {"resource": "PullRequest", "code": code}
    if field_name is not None:
        error["field"] = field_name
    if message:
        error["message"] = message
    return _json(422, {"message": "Validation Failed", "errors": [error]})


def _review_validation(message: str) -> FakeResponse:
    return _json(422, {"message": "Unprocessable Entity", "errors": [message]})


def _page(query: str) -> tuple[int, int] | None:
    """``(start index, page size)`` from ``per_page`` (1 to 100, default 30; larger is 100, as
    GitHub clamps it) and ``page`` (from 1, default 1), or ``None`` for a value that is not a
    whole number."""
    params = dict(parse_qsl(query, keep_blank_values=True))
    try:
        size = int(params.get("per_page", _DEFAULT_PER_PAGE))
        page = int(params.get("page", 1))
    except ValueError:
        return None
    size = min(max(size, 1), _MAX_PER_PAGE)
    page = max(page, 1)
    return (page - 1) * size, size


def _file_entry(given: Mapping[str, Any]) -> dict[str, Any]:
    additions, deletions = int(given["additions"]), int(given["deletions"])
    entry: dict[str, Any] = {
        "filename": str(given["filename"]),
        "status": str(given["status"]),
        "additions": additions,
        "deletions": deletions,
        "changes": additions + deletions,
    }
    if given.get("patch") is not None:
        entry["patch"] = str(given["patch"])
    return entry


def _parse_cgi(output: bytes) -> FakeResponse:
    """A CGI response: header lines up to a blank line, then the body; ``Status:`` sets it."""
    head, sep, body = output.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = output.partition(b"\n\n")
    status = 200
    headers: list[tuple[str, str]] = []
    for line in head.decode("latin-1").splitlines():
        name, _, value = line.partition(":")
        if name.lower() == "status":
            status = int(value.strip().split(" ", 1)[0])
        elif name and name.lower() != "content-length":  # set again from the body read here
            headers.append((name.strip().lower(), value.strip()))
    if not sep:
        return FakeResponse(500, (), b"git http-backend gave no response\n")
    return FakeResponse(status, tuple(headers), body)
