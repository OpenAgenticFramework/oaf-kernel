# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M05 slice 2 types (oaf-kernel#124): the ``github_token`` row, the route expansion, the exact
allowlist rule, the tool value types, and the M07/M10 slice 2 helpers they meet.

The expected ``github_token`` row and allowlists are typed from M05 section 2 *Slice 2 subset*
(S10-1), not read back from ``GITHUB_TOKEN``.
"""

import base64

import pytest
from pydantic import ValidationError

from oaf_kernel.contracts.m05_tools import (
    BUILTIN_TOOL_IDS,
    FILES_MAX_PAGES,
    FILES_PER_PAGE,
    FILES_RESULT_MAX_BYTES,
    GENERAL_TOOLS,
    GITHUB_TOKEN,
    HTTP_CONNECTION_KINDS,
    HTTP_PATH_TOOLS,
    PATCH_MAX_BYTES,
    PULL_NUMBER_MAX,
    REVIEW_BODY_MAX_CHARS,
    REVIEW_MARKER_OPENING,
    REVIEW_VERDICTS,
    REVIEWS_MAX_PAGES,
    REVIEWS_PER_PAGE,
    TRUNCATED_REASONS,
    UNTRUSTED_RESULT_TOOLS,
    ConnectionInfo,
    RouteSpec,
    ToolCall,
    ToolDescriptor,
    ToolError,
    ToolResult,
    ToolSource,
    check_repository,
    connection_fits,
    marker_binds,
    parse_review_verdict,
    posted_review_body,
    review_marker,
    route_specs_for,
)
from oaf_kernel.contracts.m10_runner import AllowedRequest, UpstreamRoute, encode_injection
from oaf_kernel.errors import ApiError

TOKEN = "ghp_plantedTokenValue0123456789abcdefXYZ"


def _connection(repository: str | None = "acme/demo") -> ConnectionInfo:
    return ConnectionInfo(
        connection_id="conn_1",
        name="demo",
        kind="github_token",
        status="ok",
        repository=repository,
        secret_hosts=GITHUB_TOKEN.secret_hosts,
        secret_id="sec_fake1",
    )


# --- the github_token row (S10-1) ----------------------------------------------------------


def test_github_token_row_is_the_contracts_table() -> None:
    k = GITHUB_TOKEN
    assert (k.kind, k.auth_method, k.secret_kind, k.secret_fields, k.settings) == (
        "github_token",
        "api_key",
        "key_value",
        ("token",),
        ("repository",),
    )
    assert k.secret_hosts == ("api.github.com", "github.com")
    assert (k.delivery, k.mintable, k.can_enter_box) == ("brokered", False, False)
    assert [t.name for t in k.route_templates] == ["github_api", "github_git"]


@pytest.mark.parametrize(
    "repository",
    ["acme/demo", "a/b", "Acme-1/web.site_2", "o" * 100 + "/" + "n" * 100, "acme/.github"],
)
def test_repository_accepted(repository: str) -> None:
    assert check_repository(repository) == repository


@pytest.mark.parametrize(
    "repository",
    [
        "",
        "acme",
        "acme/",
        "/demo",
        "acme/demo/extra",
        "acme/demo.git",
        "acme/demo.GIT",
        "acme/.",
        "acme/..",
        "../demo",
        "./demo",
        "acme/de mo",
        "acme/de%2Fmo",
        "o" * 101 + "/demo",
        "acme/" + "n" * 101,
        "acme/démo",
        "acme/demo?x=1",
    ],
)
def test_repository_refused_without_echoing_it(repository: str) -> None:
    with pytest.raises(ApiError) as refused:
        check_repository(repository)
    assert (refused.value.code, refused.value.status) == ("connection.repository_invalid", 400)
    assert refused.value.details == {}


# --- route specs ---------------------------------------------------------------------------


def test_route_specs_expand_each_template_with_the_connections_repository() -> None:
    api, git = route_specs_for(_connection(), GITHUB_TOKEN)
    assert (api.route, git.route) == ("conn_1.github_api", "conn_1.github_git")
    assert {e.path for e in api.allowed} == {
        "/repos/acme/demo/pulls",
        # S30-6: ``{number}`` stays for the broker; ``{repository}`` is filled in.
        "/repos/acme/demo/pulls/{number}/files",
        "/repos/acme/demo/pulls/{number}/reviews",
        # oaf-kernel#174: the issue paths the built-in issue tools call.
        "/repos/acme/demo/issues",
        "/repos/acme/demo/issues/{number}",
        "/repos/acme/demo/issues/{number}/comments",
        "/user",
    }
    assert {e.path for e in git.allowed} == {
        "/acme/demo.git/info/refs",
        "/acme/demo.git/git-upload-pack",
        "/acme/demo.git/git-receive-pack",
    }
    assert (api.secret_id, api.secret_field, api.delivery) == ("sec_fake1", "token", "brokered")
    assert not any("{repository}" in e.path for s in (api, git) for e in s.allowed)


def test_route_specs_refuse_a_connection_without_a_repository_or_of_another_kind() -> None:
    with pytest.raises(ValueError):
        route_specs_for(_connection(repository=None), GITHUB_TOKEN)
    with pytest.raises(ValueError):
        route_specs_for(_connection().model_copy(update={"kind": "smtp"}), GITHUB_TOKEN)
    # A stored repository that is not one owner/name never becomes a path.
    with pytest.raises(ApiError):
        route_specs_for(_connection().model_copy(update={"repository": "../x"}), GITHUB_TOKEN)


def test_route_spec_name_is_connection_dot_template() -> None:
    (api, _git) = route_specs_for(_connection(), GITHUB_TOKEN)
    with pytest.raises(ValidationError):
        RouteSpec.model_validate({**api.model_dump(), "route": "conn_1.github_git"})


def test_route_specs_never_carry_a_secret_value() -> None:
    """The type has no field that could hold the secret: none is a ``SecretStr`` or named for a
    value, and the expansion takes no secret argument at all, so a dump of every spec, built next
    to a planted token, cannot contain it. The fake's answers are checked the same way in
    ``test_m05_fake.py``."""
    assert "token" not in RouteSpec.model_fields and "secret" not in RouteSpec.model_fields
    assert all("SecretStr" not in str(f.annotation) for f in RouteSpec.model_fields.values())
    for spec in route_specs_for(_connection(), GITHUB_TOKEN):
        dumped = spec.model_dump_json()
        assert TOKEN not in dumped
        assert base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode() not in dumped


# --- the exact allowlist (M10 AllowedRequest, S10-3) ----------------------------------------

_PULLS_GET = AllowedRequest(
    method="GET", path="/repos/acme/demo/pulls", query_keys=frozenset({"head", "state"})
)
_REFS = AllowedRequest(
    method="GET", path="/acme/demo.git/info/refs", query_fixed=(("service", "git-upload-pack"),)
)


@pytest.mark.parametrize(
    ("entry", "method", "path", "query", "admitted"),
    [
        (_PULLS_GET, "GET", "/repos/acme/demo/pulls", [], True),
        (
            _PULLS_GET,
            "GET",
            "/repos/acme/demo/pulls",
            [("head", "acme:x"), ("state", "open")],
            True,
        ),
        (_PULLS_GET, "GET", "/repos/acme/demo/pulls", [("page", "2")], False),
        (_PULLS_GET, "POST", "/repos/acme/demo/pulls", [], False),
        (_PULLS_GET, "GET", "/repos/acme/demo/pulls/1", [], False),
        (_PULLS_GET, "GET", "/repos/acme/other/pulls", [], False),
        (_REFS, "GET", "/acme/demo.git/info/refs", [("service", "git-upload-pack")], True),
        (_REFS, "GET", "/acme/demo.git/info/refs", [], False),
        (_REFS, "GET", "/acme/demo.git/info/refs", [("service", "git-upload-archive")], False),
        (
            _REFS,
            "GET",
            "/acme/demo.git/info/refs",
            [("service", "git-upload-pack"), ("service", "git-upload-pack")],
            False,
        ),
        (
            _REFS,
            "GET",
            "/acme/demo.git/info/refs",
            [("service", "git-upload-pack"), ("x", "1")],
            False,
        ),
    ],
)
def test_allowed_request_is_exact(
    entry: AllowedRequest, method: str, path: str, query: list[tuple[str, str]], admitted: bool
) -> None:
    assert entry.admits(method, path, query) is admitted


def test_a_connection_route_without_an_allowlist_admits_nothing() -> None:
    route = UpstreamRoute(
        kind="connection", base_url="https://api.github.com", auth="api_key", allowed=None
    )
    assert route.admits("GET", "/anything", []) is False
    with pytest.raises(ValidationError):
        UpstreamRoute(kind="connection", base_url="https://x", auth="api_key", paths=("/",))


def test_a_spec_becomes_an_upstream_route_that_refuses_the_refs_api() -> None:
    api, git = (s.upstream_route() for s in route_specs_for(_connection(), GITHUB_TOKEN))
    assert api.admits("POST", "/repos/acme/demo/pulls", [])
    assert not api.admits("PATCH", "/repos/acme/demo/git/refs/heads/main", [])
    assert git.admits("POST", "/acme/demo.git/git-receive-pack", [])
    assert not git.admits("POST", "/acme/demo.git/git-receive-pack", [("x", "1")])


def test_injection_encodings() -> None:
    api, git = (s.upstream_route() for s in route_specs_for(_connection(), GITHUB_TOKEN))
    assert encode_injection(api, TOKEN) == f"Bearer {TOKEN}"
    expected = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
    assert encode_injection(git, TOKEN) == f"Basic {expected}"
    bare = UpstreamRoute(kind="provider", base_url="https://x", inject_header="x-api-key")
    assert encode_injection(bare, TOKEN) == TOKEN
    with pytest.raises(ValidationError):
        UpstreamRoute(
            kind="connection",
            base_url="https://x",
            inject_scheme="Bearer",
            inject_encoding="basic_x_access_token",
        )


# --- tool value types ---------------------------------------------------------------------


def test_a_tool_result_carries_exactly_one_of_output_and_error() -> None:
    ToolResult(output={"paths": []}, untrusted=True)
    ToolResult(error=ToolError(code="tool.path_outside_workspace"), untrusted=True)
    with pytest.raises(ValidationError):
        ToolResult(untrusted=False)
    with pytest.raises(ValidationError):
        ToolResult(output={}, error=ToolError(code="tool.not_found"), untrusted=False)


def test_a_tool_error_code_is_catalogued() -> None:
    with pytest.raises(ValidationError):
        ToolError(code="tool.made_up")


def test_a_builtin_descriptor_names_no_package() -> None:
    fields = {
        "tool_id": "files.read",
        "name": "Read",
        "schema_version": 1,
        "input_schema": {},
        "output_schema": {},
        "effect": "read",
        "source": "builtin",
    }
    assert ToolDescriptor.model_validate(fields).ref().tool_id == "files.read"
    with pytest.raises(ValidationError):
        ToolDescriptor.model_validate({**fields, "package": "oaf/builtins"})


def test_untrusted_result_tools_are_the_s10_2_and_s30_5_names() -> None:
    assert (
        frozenset(
            {
                "files.list",
                "files.read",
                "git.open_pull_request",
                "github.get_pull_request_files",
                "github.post_pull_request_review",
                "web.fetch",
                "http.get",
                "http.request",
                "rss.read",
            }
        )
        == UNTRUSTED_RESULT_TOOLS
    )


def test_a_tool_call_needs_a_tool_and_a_version() -> None:
    with pytest.raises(ValidationError):
        ToolCall(tool_id="", schema_version=1)
    with pytest.raises(ValidationError):
        ToolCall(tool_id="files.read", schema_version=0)


def test_route_specs_cross_the_wire_unchanged() -> None:
    """``query_fixed`` (pairs) and ``query_keys`` (a set) survive the JSON the internal listener
    sends, so the broker matches on exactly what M5 built."""
    from oaf_kernel.contracts.m05_tools import RouteSpecs

    sent = RouteSpecs(routes=list(route_specs_for(_connection(), GITHUB_TOKEN)))
    received = RouteSpecs.model_validate_json(sent.model_dump_json())
    assert received == sent
    git = received.routes[1].upstream_route()
    assert git.admits("GET", "/acme/demo.git/info/refs", [("service", "git-receive-pack")])


# --- slices 3 and 4: the reviewer's tools (S30-5) --------------------------------------------


RUN = "run_0190c0de00007000800000000000abcd"
OTHER_RUN = "run_0190c0de00007000800000000000dcba"


def test_the_catalogue_has_six_tools_and_the_numbers_are_the_contracts() -> None:
    assert BUILTIN_TOOL_IDS == (
        "files.list",
        "files.read",
        "files.write",
        "git.open_pull_request",
        "github.get_pull_request_files",
        "github.post_pull_request_review",
    )
    assert PULL_NUMBER_MAX == 9_999_999_999 == int("9" * 10)
    assert (FILES_PER_PAGE, FILES_MAX_PAGES) == (100, 10)
    assert (REVIEWS_PER_PAGE, REVIEWS_MAX_PAGES) == (100, 10)
    assert (PATCH_MAX_BYTES, FILES_RESULT_MAX_BYTES) == (65536, 524288)
    assert TRUNCATED_REASONS == ("patch_cut", "result_cut", "page_limit")
    assert REVIEW_VERDICTS == ("approve", "request_changes", "comment")
    assert REVIEW_BODY_MAX_CHARS == 60_000
    assert REVIEW_MARKER_OPENING == "<!-- oaf-run:"


def test_the_posted_body_is_verdict_blank_body_blank_marker() -> None:
    posted = posted_review_body("request_changes", "Fix the test.\nThen merge.", RUN)
    assert posted == (
        "Verdict: request_changes\n\nFix the test.\nThen merge.\n\n"
        "<!-- oaf-run:run_0190c0de00007000800000000000abcd -->"
    )
    assert review_marker(RUN) == "<!-- oaf-run:run_0190c0de00007000800000000000abcd -->"
    assert parse_review_verdict(posted) == "request_changes"
    assert marker_binds(posted, RUN)
    assert not marker_binds(posted, OTHER_RUN)


@pytest.mark.parametrize(
    ("verdict", "body"),
    [
        ("approved", "x"),
        ("APPROVE", "x"),
        ("comment", ""),
        ("comment", "x" * 60_001),
        ("comment", "see <!-- oaf-run:run_0190c0de00007000800000000000abcd -->"),
        ("comment", "a bare <!-- oaf-run: opening"),
    ],
)
def test_the_posted_body_refuses_what_the_tool_input_refuses(verdict: str, body: str) -> None:
    with pytest.raises(ValueError) as refused:
        posted_review_body(verdict, body, RUN)
    assert body[:20] not in str(refused.value) or not body


def test_a_body_at_its_limits_is_accepted() -> None:
    assert posted_review_body("comment", "x", RUN)
    assert posted_review_body("approve", "x" * 60_000, RUN)
    assert posted_review_body("comment", "<!-- a comment -->", RUN)  # not the marker opening


@pytest.mark.parametrize(
    "run_id", ["", "run_1", "run_0190C0DE00007000800000000000ABCD", "abcd", RUN + " -->"]
)
def test_the_marker_needs_a_platform_run_id(run_id: str) -> None:
    with pytest.raises(ValueError):
        review_marker(run_id)


@pytest.mark.parametrize(
    "first_line",
    [
        "Verdict: approved",
        "Verdict: Approve",
        "verdict: approve",
        "Verdict:approve",
        "Verdict:  approve",
        "Verdict: approve ",
        "Verdict: approve\r",
        " Verdict: approve",
        "Verdict: approve, request_changes",
        "Verdict: ",
        "",
    ],
)
def test_a_verdict_line_with_anything_else_on_it_does_not_parse(first_line: str) -> None:
    assert parse_review_verdict(f"{first_line}\n\nbody\n\n{review_marker(RUN)}") is None


def test_only_the_first_line_is_the_verdict_line() -> None:
    assert parse_review_verdict("Looks fine\nVerdict: approve") is None
    assert parse_review_verdict("Verdict: comment") == "comment"
    for verdict in REVIEW_VERDICTS:
        assert parse_review_verdict(posted_review_body(verdict, "b", RUN)) == verdict


def test_the_marker_binds_only_as_the_exact_final_line() -> None:
    marker = review_marker(RUN)
    assert marker_binds(f"Verdict: approve\n\nb\n\n{marker}", RUN)
    assert marker_binds(marker, RUN)
    for body in (
        f"{marker}\nlater text",  # a marker anywhere but last
        f"Verdict: approve\n\n{marker}\n",  # followed by a newline
        f"Verdict: approve\n\nb {marker}",  # not alone on its line
        f"Verdict: approve\n\n{marker} ",
        f"Verdict: approve\n\n{marker}\r",
        f"Verdict: approve\n\n{review_marker(OTHER_RUN)}",
        "Verdict: approve\n\nno marker",
        "",
    ):
        assert not marker_binds(body, RUN), body


# --- the built-in issue tools' paths (oaf-kernel#174) ----------------------------------------


def _api_route() -> UpstreamRoute:
    (api, _git) = route_specs_for(_connection(), GITHUB_TOKEN)
    return api.upstream_route()


@pytest.mark.parametrize(
    ("method", "path", "query"),
    [
        # github.get_issue
        ("GET", "/repos/acme/demo/issues/7", []),
        ("GET", "/repos/acme/demo/issues/9999999999", []),
        # github.list_issues and github.find_by_marker
        ("GET", "/repos/acme/demo/issues", []),
        (
            "GET",
            "/repos/acme/demo/issues",
            [
                ("state", "open"),
                ("sort", "created"),
                ("direction", "desc"),
                ("per_page", "100"),
                ("page", "2"),
            ],
        ),
        # github.create_issue
        ("POST", "/repos/acme/demo/issues", []),
        # github.find_by_marker reading comments
        ("GET", "/repos/acme/demo/issues/7/comments", []),
        ("GET", "/repos/acme/demo/issues/7/comments", [("per_page", "100"), ("page", "3")]),
        # github.comment
        ("POST", "/repos/acme/demo/issues/7/comments", []),
        # A free key repeated is still admitted: "once" is ``query_fixed``'s rule (S10-3), and
        # none of the issue entries fixes a key. GitHub reads the last ``page``.
        ("GET", "/repos/acme/demo/issues", [("page", "1"), ("page", "2")]),
    ],
)
def test_the_api_route_admits_the_issue_requests_the_builtin_tools_make(
    method: str, path: str, query: list[tuple[str, str]]
) -> None:
    assert _api_route().admits(method, path, query) is True


@pytest.mark.parametrize(
    ("method", "path", "query"),
    [
        # Another repository, existing or not, is never reachable through this connection.
        ("GET", "/repos/acme/other/issues/7", []),
        ("GET", "/repos/acme/other/issues", []),
        ("POST", "/repos/acme/other/issues", []),
        ("GET", "/repos/acme/other/issues/7/comments", []),
        ("POST", "/repos/acme/other/issues/7/comments", []),
        # A query key that is not listed, on each entry that takes any.
        ("GET", "/repos/acme/demo/issues", [("labels", "bug")]),
        ("GET", "/repos/acme/demo/issues", [("state", "open"), ("creator", "someone")]),
        ("GET", "/repos/acme/demo/issues", [("since", "2026-01-01")]),
        ("GET", "/repos/acme/demo/issues/7/comments", [("since", "2026-01-01")]),
        ("GET", "/repos/acme/demo/issues/7/comments", [("per_page", "100"), ("sort", "created")]),
        # The reads of one issue and the two writes take no query at all.
        ("GET", "/repos/acme/demo/issues/7", [("per_page", "100")]),
        ("POST", "/repos/acme/demo/issues", [("state", "open")]),
        ("POST", "/repos/acme/demo/issues/7/comments", [("page", "1")]),
        # Nothing else about an issue: no edit, no close, no labels, no reactions, no search.
        ("PATCH", "/repos/acme/demo/issues/7", []),
        ("PUT", "/repos/acme/demo/issues/7", []),
        ("DELETE", "/repos/acme/demo/issues/7/comments", []),
        ("GET", "/repos/acme/demo/issues/7/labels", []),
        ("POST", "/repos/acme/demo/issues/7/labels", []),
        ("GET", "/repos/acme/demo/issues/7/reactions", []),
        ("GET", "/repos/acme/demo/issues/comments", []),
        ("GET", "/repos/acme/demo/issues/comments/7", []),
        ("GET", "/repos/acme/demo/issues/events", []),
        ("GET", "/issues", []),
        ("GET", "/search/issues", [("q", "repo:acme/demo")]),
        # ``{number}`` is one plain number: no leading zero, 1 to 10 digits, not percent-encoded.
        ("GET", "/repos/acme/demo/issues/0/comments", []),
        ("GET", "/repos/acme/demo/issues/07", []),
        ("GET", "/repos/acme/demo/issues/12345678901", []),
        ("GET", "/repos/acme/demo/issues/%37", []),
        ("GET", "/repos/acme/demo/issues/7/comments/1", []),
    ],
)
def test_the_api_route_refuses_everything_else_about_an_issue(
    method: str, path: str, query: list[tuple[str, str]]
) -> None:
    assert _api_route().admits(method, path, query) is False


def test_the_issue_entries_are_the_contracts_five_and_their_query_keys() -> None:
    """The five entries oaf-kernel#174 names, typed from the issue rather than read back: the
    reads of one issue and the two writes take no query key at all."""
    (api, _git) = route_specs_for(_connection(), GITHUB_TOKEN)
    issues = {
        (e.method, e.path): (e.query_keys, e.query_fixed)
        for e in api.allowed
        if "/issues" in e.path
    }
    assert issues == {
        ("GET", "/repos/acme/demo/issues/{number}"): (frozenset(), ()),
        ("GET", "/repos/acme/demo/issues"): (
            frozenset({"state", "sort", "direction", "per_page", "page"}),
            (),
        ),
        ("POST", "/repos/acme/demo/issues"): (frozenset(), ()),
        ("GET", "/repos/acme/demo/issues/{number}/comments"): (
            frozenset({"per_page", "page"}),
            (),
        ),
        ("POST", "/repos/acme/demo/issues/{number}/comments"): (frozenset(), ()),
    }


# --- connection_fits (2026-11-29, OpenAgenticFramework#671) -------------------------------------
#
# M08 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 3 as one function, which M08's
# publish and test freeze and M09's step hand-out all read. The table below is typed from that
# amendment, not read back from the function.


def _descriptor(
    tool_id: str,
    *,
    connection_kind: str | None = None,
    source: ToolSource = "builtin",
    package: str | None = None,
) -> ToolDescriptor:
    return ToolDescriptor(
        tool_id=tool_id,
        name=tool_id,
        schema_version=1,
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        effect="read",
        connection_kind=connection_kind,
        source=source,
        package=package,
        package_version="1.0.0" if package is not None else None,
        identity_digest=f"sha256:{'a' * 64}" if package is not None else None,
    )


def test_the_http_tables_are_the_contracts() -> None:
    """Typed from M05's seed kinds and the amendment's two path tools."""
    assert HTTP_CONNECTION_KINDS == {"http_api_key", "http_bearer", "http_basic"}
    assert HTTP_PATH_TOOLS == {"http.get", "http.request"}
    # Both path tools are general web tools of the platform package, so the leniency below is
    # about tools that really do take a path under a connection's own address.
    assert HTTP_PATH_TOOLS <= set(GENERAL_TOOLS)


@pytest.mark.parametrize("kind", [None, "http_bearer", "http_api_key", "http_basic", "imap_smtp"])
def test_a_tool_that_declares_a_kind_fits_that_kind_and_nothing_else(kind: str | None) -> None:
    """ "The tool's own ``connection_kind``" -- so no connection does **not** fit one that names a
    kind, which is the second half of the amendment's "a tool with a ``connection_kind`` and no
    connection on the node is refused too"."""
    tool = _descriptor("mail.deliver", connection_kind="imap_smtp")
    assert connection_fits(tool, kind) is (kind == "imap_smtp")


@pytest.mark.parametrize("tool_id", sorted(HTTP_PATH_TOOLS))
@pytest.mark.parametrize(
    ("kind", "fits"),
    [
        (None, True),
        ("http_api_key", True),
        ("http_bearer", True),
        ("http_basic", True),
        ("imap_smtp", False),
        ("github_token", False),
        ("gmail", False),
    ],
)
def test_a_platform_path_tool_takes_no_connection_or_an_http_kind(
    tool_id: str, kind: str | None, fits: bool
) -> None:
    for tool in (
        _descriptor(tool_id),
        _descriptor(tool_id, source="extension", package="oaf/builtin"),
    ):
        assert connection_fits(tool, kind) is fits, (tool.source, kind)


@pytest.mark.parametrize("kind", [None, "http_bearer", "imap_smtp"])
def test_a_tool_that_takes_none_takes_none(kind: str | None) -> None:
    """ "a tool that takes none takes none": every tool that is neither of the two cases above."""
    assert connection_fits(_descriptor("files.read"), kind) is (kind is None)


@pytest.mark.parametrize("kind", ["http_bearer", "http_api_key", "http_basic"])
@pytest.mark.parametrize("source", ["mcp", "openapi", "extension"])
def test_an_import_named_like_a_path_tool_does_not_inherit_its_leniency(
    kind: str, source: ToolSource
) -> None:
    """The leniency is keyed on a tool **id**, and an imported operation may carry any id. Only
    the platform publisher's ``http.get`` and ``http.request`` take an HTTP kind; an import that
    borrows the name takes no connection, like any other tool that declares none."""
    package = "acme/web" if source == "extension" else None
    tool = _descriptor("http.request", source=source, package=package)
    assert connection_fits(tool, kind) is False
    assert connection_fits(tool, None) is True
