# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M05ApiCatalogueSuite`` against ``FakeTools`` (OpenAgenticFramework#598, part B).

The approval an assistant's import uses is the fake's scripted ``assistant_change``
(``script_import_approval``), standing in for M09: created by the run at the entry's current
settings revision with the content hash ``approval_view`` answers, and answered by a person.
"""

import itertools
import re

import pytest
from pydantic import SecretStr, ValidationError

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m05_tools import (
    GENERAL_TOOLS,
    ApiCatalogueEntryDetail,
    CatalogueImportIn,
    HttpCall,
    ToolDescriptor,
    ToolQuery,
    ToolSummary,
    catalogue_import_hash,
    imported_tool_id,
    query_words,
    search_score,
)
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m05_tools import FakeTools
from oaf_kernel.ids import new_id
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m05_tools import (
    CATALOGUE_SECTION_7,
    M05ApiCatalogueSuite,
    catalogue_entry,
)

_SEQ = itertools.count(1)
_ACTOR_KIND = {"api_key": "api_key", "run": "run", "job": "job"}


def _ctx(tenant: str, kind: CredentialKind, actor_id: str | None = None) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind=_ACTOR_KIND.get(kind, "user"), id=actor_id or f"act_{next(_SEQ)}"),  # type: ignore[arg-type]
        credential=kind,
        credential_hash=SecretStr("hash-planted"),
        source="ui",
        request_id="req_1",
    )


class FakeCatalogueHarness:
    kind = "fake"

    def __init__(self) -> None:
        self.fake = FakeTools()

    async def context(self, tenant: str, kind: CredentialKind, role: str | None = None):
        ctx = _ctx(tenant, kind)
        self.fake.set_role(ctx.actor.id, role or "builder")  # type: ignore[arg-type]
        return ctx

    async def advance(self, delta) -> None:  # noqa: ANN001
        self.fake.clock.advance(delta)

    async def ship_entry(self, entry: ApiCatalogueEntryDetail) -> None:
        if entry.slug in self.fake._catalogue:
            self.fake.reship_catalogue_entry(entry.slug, entry)
        else:
            self.fake.add_catalogue_entry(entry)

    def catalogue(self) -> FakeTools:
        return self.fake

    def tools(self) -> FakeTools:
        return self.fake

    async def add_builtin(self, descriptor: ToolDescriptor) -> None:
        self.fake.add_tool(descriptor)

    async def create_github_connection(self, ctx: TenantContext, repository: str, token: str):
        info = self.fake.add_connection(ctx, name="demo", repository=repository, secret=token)
        return info.connection_id

    async def update_connection(self, ctx, connection_id, **fields) -> None:  # noqa: ANN001
        await self.fake.update_connection(ctx, connection_id, **fields)

    async def assistant_run(self, tenant: str) -> TenantContext:
        return _ctx(tenant, "run", actor_id=f"run_{next(_SEQ):032x}")

    async def approved_import(
        self, run: TenantContext, slug: str, body: CatalogueImportIn, *, approved: bool = True
    ) -> str:
        action_id = new_id("pa")
        self.fake.script_import_approval(action_id, run, slug, body, approved=approved)
        return action_id

    async def lose_next_answer_after_consume(self) -> None:
        self.fake.fail_after_consume = True


@pytest.fixture
def harness() -> FakeCatalogueHarness:
    return FakeCatalogueHarness()


class TestM05ApiCatalogueFake(M05ApiCatalogueSuite):
    """Every name runs on the fake but the concurrency one, a database lock (``REAL_ONLY``)."""


def test_the_suite_is_registered_and_its_names_are_section_7s() -> None:
    assert SUITES["M05ApiCatalogueSuite"] is M05ApiCatalogueSuite
    written = {n for n in dir(M05ApiCatalogueSuite) if n.startswith("test_")}
    assert written == set(CATALOGUE_SECTION_7)
    assert REAL_ONLY["M05ApiCatalogueSuite"] <= written


def test_query_words_fold_plurals_and_drop_one_letter_words() -> None:
    assert query_words("List an organisation's repositories with their STARS") == (
        "list",
        "an",
        "organisation",
        "repositorie",
        "with",
        "their",
        "star",
    )
    assert query_words(None) == () and query_words("a b c") == ()
    assert query_words("repos repo") == ("repo",)  # each word once


def test_imported_tool_id_is_one_segment_with_no_slash() -> None:
    """The id oaf-api gives an imported operation (``mcp_tool_id``, oaf-api#66): a ``/`` cannot
    sit in ``GET /v1/tools/{tool_id}`` nor in a model's tool name."""
    opi = "opi_" + "0" * 32
    assert imported_tool_id(opi, "repos/list-for-org") == f"{opi}.repos_list_for_org"
    assert imported_tool_id(opi, "Get-Issue") == f"{opi}.get_issue"
    assert imported_tool_id(opi, "2fa/enable") == f"{opi}.t_2fa_enable"
    assert imported_tool_id(opi, "_x") == f"{opi}.t__x"
    long = imported_tool_id(opi, "a" * 100)
    assert long == f"{opi}." + "a" * 64
    for key in ("repos/get", "search/repos", "orgs/get"):
        segment = imported_tool_id(opi, key).partition(".")[2]
        assert re.fullmatch(r"[a-z][a-z0-9_]{0,63}", segment), segment


@pytest.mark.parametrize(
    "second",
    [
        "repos-get",  # one segment once written: repos_get
        "Repos/Get",
    ],
)
def test_an_entry_whose_two_operations_import_as_one_tool_id_is_refused(second: str) -> None:
    entry = catalogue_entry()
    first = entry.operations[0].model_copy(update={"key": "repos/get"})
    clash = entry.operations[1].model_copy(update={"key": second})
    fields = entry.model_dump()
    fields["operations"] = [first.model_dump(), clash.model_dump()]
    with pytest.raises(ValidationError):
        ApiCatalogueEntryDetail.model_validate(fields)
    fields["operations"][1]["key"] = "repos/list"  # the nearest accepted entry
    ApiCatalogueEntryDetail.model_validate(fields)


def test_an_entry_whose_two_long_keys_share_their_first_64_characters_is_refused() -> None:
    entry = catalogue_entry()
    fields = entry.model_dump()
    fields["operations"] = [
        {**fields["operations"][0], "key": "a" * 64 + "x"},
        {**fields["operations"][1], "key": "a" * 64 + "y"},
    ]
    with pytest.raises(ValidationError):
        ApiCatalogueEntryDetail.model_validate(fields)


def test_search_score_counts_distinct_words_in_texts_or_keywords() -> None:
    words = query_words("github repositories stars")
    assert search_score(words, ["List repositories"], ["star"]) == 2
    assert search_score(words, ["nothing here"]) == 0
    assert search_score((), ["anything"]) == 0  # no words: matches everything with score 0


def test_catalogue_import_hash_is_order_free_and_covers_every_field() -> None:
    base = {
        "slug": "github",
        "document_digest": "sha256:" + "a" * 64,
        "operations": ["b", "a"],
        "connection_id": None,
        "for_target_id": "agt_1",
    }
    same = catalogue_import_hash(**{**base, "operations": ["a", "b", "a"]})  # type: ignore[arg-type]
    assert catalogue_import_hash(**base) == same  # type: ignore[arg-type]
    for field, other in (
        ("slug", "other"),
        ("document_digest", "sha256:" + "b" * 64),
        ("operations", ["a"]),
        ("connection_id", "conn_1"),
        ("for_target_id", None),
    ):
        assert catalogue_import_hash(**{**base, field: other}) != same, field  # type: ignore[arg-type]


def test_descriptor_import_fields_hold_their_rules() -> None:
    call = HttpCall.model_validate(
        {
            "method": "GET",
            "path": "/orgs/{org}/repos",
            "server_host": "api.github.com",
            "parameters": [{"name": "org", "in": "path", "required": True}],
        }
    )
    common = {
        "tool_id": "opi_1.repos/list-for-org",
        "name": "repos/list-for-org",
        "schema_version": 1,
        "input_schema": {"type": "object"},
        "output_schema": {"type": "object"},
        "effect": "read",
    }
    ok = ToolDescriptor.model_validate(
        {
            **common,
            "source": "openapi",
            "hosts": ["api.github.com"],
            "http_call": call,
            "catalogue_entry": "github",
            "document_digest": "sha256:" + "c" * 64,
            "keywords": ["repository", "star"],
        }
    )
    # Written only when set: a descriptor without the fields serialises exactly as before.
    plain = ToolDescriptor.model_validate({**common, "source": "builtin"})
    assert "http_call" not in plain.model_dump() and "keywords" not in plain.model_dump()
    assert ToolDescriptor.model_validate(ok.model_dump()) == ok
    for bad in (
        {**common, "source": "builtin", "http_call": call, "hosts": ["api.github.com"]},
        {**common, "source": "openapi", "http_call": call, "hosts": ["other.example"]},
        {**common, "source": "openapi", "catalogue_entry": "github"},
        {**common, "source": "builtin", "keywords": ["Not Lowercase"]},
        {**common, "source": "builtin", "keywords": [f"w{i}" for i in range(17)]},
    ):
        with pytest.raises(ValidationError):
            ToolDescriptor.model_validate(bad)
    for bad_call in (
        {"method": "GET", "path": "/orgs/{org}", "server_host": "api.github.com"},
        {"method": "GET", "path": "/x", "server_host": "10.0.0.5"},
        {"method": "GET", "path": "/x", "server_host": "API.github.com"},
    ):
        with pytest.raises(ValidationError):
            HttpCall.model_validate(bad_call)


def test_general_summary_is_written_only_when_true() -> None:
    summary = ToolSummary(
        tool_id="web.fetch", name="web.fetch", schema_version=1, effect="read", source="builtin"
    )
    assert "general" not in summary.model_dump()
    assert summary.model_copy(update={"general": True}).model_dump()["general"] is True
    assert GENERAL_TOOLS == ("web.fetch", "http.get", "http.request")


async def test_with_general_answers_nothing_when_the_general_tools_already_matched() -> None:
    harness = FakeCatalogueHarness()
    builder = await harness.context("t1", "session", "builder")
    from oaf_kernel.testing.m05_tools import _echo_general

    await harness.add_builtin(_echo_general("web.fetch"))
    listed = await harness.fake.find_tools(
        builder, ToolQuery(q="web page", with_general=True), _params()
    )
    assert "web.fetch" in {t.tool_id for t in listed.items}
    assert "web.fetch" not in {t.tool_id for t in listed.general}


async def test_shipped_entry_round_trips_and_detail_lists_its_operations() -> None:
    harness = FakeCatalogueHarness()
    await harness.ship_entry(catalogue_entry())
    builder = await harness.context("t1", "session", "builder")
    detail = await harness.fake.get_entry(builder, "demo")
    assert detail.addable_public == ("repos/list-for-org", "repos/get")
    assert len(detail.addable_with_connection) == 4 and detail.settings_revision == 1


def _params():  # noqa: ANN202
    from oaf_kernel.pagination import PageParams

    return PageParams()


async def test_list_entries_pages_with_a_cursor() -> None:
    harness = FakeCatalogueHarness()
    for slug in ("alpha", "beta", "gamma"):
        await harness.ship_entry(catalogue_entry().model_copy(update={"slug": slug}))
    builder = await harness.context("t1", "session", "builder")
    from oaf_kernel.pagination import PageParams

    seen: list[str] = []
    cursor = None
    for _ in range(5):
        page = await harness.fake.list_entries(builder, None, PageParams(limit=2, cursor=cursor))
        seen += [e.slug for e in page.items]
        cursor = page.next_cursor
        if cursor is None:
            break
    assert seen == ["alpha", "beta", "gamma"]


async def test_reimport_after_an_operation_left_the_entry_drops_it_and_keeps_its_versions() -> None:
    harness = FakeCatalogueHarness()
    await harness.ship_entry(catalogue_entry())
    builder = await harness.context("t1", "session", "builder")
    body = CatalogueImportIn(operations=("repos/list-for-org", "repos/get"))
    opi = await harness.fake.import_entry(builder, "demo", body)
    shrunk = catalogue_entry("sha256:" + "b" * 64)
    shrunk = shrunk.model_copy(
        update={"operations": tuple(o for o in shrunk.operations if o.key != "repos/get")}
    )
    await harness.ship_entry(shrunk)
    await harness.fake.import_entry(
        builder, "demo", CatalogueImportIn(operations=("repos/list-for-org",))
    )
    detail = await harness.fake.get_entry(builder, "demo")
    assert detail.imports[0].operations == ("repos/list-for-org",)
    from oaf_kernel.contracts.m05_tools import ToolRef

    kept = await harness.fake.describe_tool(
        builder, ToolRef(tool_id=imported_tool_id(opi, "repos/get"), schema_version=1)
    )
    assert kept.document_digest == "sha256:" + "a" * 64  # a pin of it still resolves
    from oaf_kernel.contracts.m05_tools import ToolQuery as Query
    from oaf_kernel.pagination import PageParams

    found = await harness.fake.find_tools(builder, Query(q="repos"), PageParams())
    assert imported_tool_id(opi, "repos/get") not in {
        t.tool_id for t in found.items
    }  # never offered again


async def test_reimport_whose_new_key_is_the_old_keys_tool_id_keeps_that_tool_offered() -> None:
    """``repos/get`` replaced by ``repos-get`` in a later release: one tool id, so the key that
    left withdraws nothing the key that replaced it registers."""
    from oaf_kernel.contracts.m05_tools import ToolQuery
    from oaf_kernel.pagination import PageParams

    harness = FakeCatalogueHarness()
    await harness.ship_entry(catalogue_entry())
    builder = await harness.context("t1", "session", "builder")
    body = CatalogueImportIn(operations=("repos/list-for-org", "repos/get"))
    opi = await harness.fake.import_entry(builder, "demo", body)
    renamed = catalogue_entry("sha256:" + "b" * 64)
    renamed = renamed.model_copy(
        update={
            "operations": tuple(
                o.model_copy(update={"key": "repos-get"}) if o.key == "repos/get" else o
                for o in renamed.operations
            )
        }
    )
    await harness.ship_entry(renamed)
    again = CatalogueImportIn(operations=("repos/list-for-org", "repos-get"))
    assert await harness.fake.import_entry(builder, "demo", again) == opi
    found = await harness.fake.find_tools(builder, ToolQuery(q="repos"), PageParams())
    assert imported_tool_id(opi, "repos-get") == imported_tool_id(opi, "repos/get")
    assert imported_tool_id(opi, "repos-get") in {t.tool_id for t in found.items}


async def test_imported_input_schema_requires_its_path_values() -> None:
    from jsonschema import Draft202012Validator

    from oaf_kernel.contracts.m05_tools import ToolRef

    harness = FakeCatalogueHarness()
    await harness.ship_entry(catalogue_entry())
    builder = await harness.context("t1", "session", "builder")
    opi = await harness.fake.import_entry(
        builder, "demo", CatalogueImportIn(operations=("repos/list-for-org",))
    )
    tool = await harness.fake.describe_tool(
        builder, ToolRef(tool_id=imported_tool_id(opi, "repos/list-for-org"), schema_version=1)
    )
    validator = Draft202012Validator(tool.input_schema)
    assert not validator.is_valid({}) and not validator.is_valid({"path": {}})
    assert validator.is_valid({"path": {"org": "acme"}})


async def test_general_tools_keep_the_querys_filters() -> None:
    from oaf_kernel.pagination import PageParams
    from oaf_kernel.testing.m05_tools import _echo_general

    harness = FakeCatalogueHarness()
    for tool_id in ("web.fetch", "http.request"):
        await harness.add_builtin(_echo_general(tool_id))
    builder = await harness.context("t1", "session", "builder")
    listed = await harness.fake.find_tools(
        builder, ToolQuery(q="file", effect="read", with_general=True), PageParams()
    )
    general = {t.tool_id for t in listed.general}
    assert "web.fetch" in general and "http.request" not in general  # a write tool is filtered


async def test_imports_allowed_is_per_tenant() -> None:
    harness = FakeCatalogueHarness()
    await harness.ship_entry(catalogue_entry())
    owner = await harness.context("t1", "session", "builder")
    conn = await harness.create_github_connection(owner, "acme/demo", "planted")
    await harness.update_connection(owner, conn, allows_imported_operations=True)
    assert ("t1", conn) in harness.fake._imports_allowed
    assert ("t2", conn) not in harness.fake._imports_allowed


async def test_a_refused_import_changes_nothing() -> None:
    harness = FakeCatalogueHarness()
    entry = catalogue_entry()
    await harness.ship_entry(entry)
    builder = await harness.context("t1", "session", "builder")
    opi = await harness.fake.import_entry(
        builder, "demo", CatalogueImportIn(operations=("repos/list-for-org",))
    )
    before = (
        dict(harness.fake._tools),
        {k: set(v.operations) for k, v in harness.fake._catalogue_imports.items()},
    )  # noqa: E501
    broken = entry.model_copy(
        update={
            "document_digest": "sha256:" + "b" * 64,
            "operations": (
                *entry.operations[:1],
                entry.operations[1].model_copy(update={"path": "/repos/{owner}/{owner}"}),
                *entry.operations[2:],
            ),
        }
    )
    await harness.ship_entry(broken)
    with pytest.raises(ValidationError):
        await harness.fake.import_entry(
            builder, "demo", CatalogueImportIn(operations=("repos/list-for-org", "repos/get"))
        )
    after = (
        dict(harness.fake._tools),
        {k: set(v.operations) for k, v in harness.fake._catalogue_imports.items()},
    )  # noqa: E501
    assert after == before and opi


def test_http_parameter_dumps_in_on_the_wire_by_default() -> None:
    from oaf_kernel.contracts.m05_tools import HttpParameter

    param = HttpParameter.model_validate({"name": "org", "in": "path", "required": True})
    assert param.model_dump() == {"name": "org", "in": "path", "required": True}
    assert '"in":"path"' in param.model_dump_json() and "where" not in param.model_dump_json()
    call = HttpCall(
        method="GET", path="/orgs/{org}", server_host="api.github.com", parameters=(param,)
    )
    assert call.model_dump()["parameters"][0]["in"] == "path"
    # And it reads back from its own dump.
    assert HttpCall.model_validate_json(call.model_dump_json()) == call


async def test_internal_catalogue_approval_view_is_the_entry_view_for_its_confirmed_target() -> (
    None
):
    """``ToolsInternalV1.catalogue_approval_view`` (M09 item 1): M9's read of the card under the
    creating run, refused for a confirmed target that is not this entry."""
    from oaf_kernel.contracts.m01_identity import TargetRef
    from oaf_kernel.contracts.m05_tools import CatalogueApprovalViewRequest
    from oaf_kernel.fakes.m05_tools import FakeToolsInternal

    harness = FakeCatalogueHarness()
    await harness.ship_entry(catalogue_entry())
    run = await harness.assistant_run("t1")
    served = FakeToolsInternal(harness.fake, None)  # type: ignore[arg-type]
    request = CatalogueApprovalViewRequest(
        slug="demo",
        revision=1,
        operations=("repos/list-for-org",),
        for_target_id="agt_x",
        operation_id="createPendingAction",
        confirmed_target=TargetRef(kind="api_catalogue_entry", id="demo"),
    )
    token = current_tenant_context.set(run)
    try:
        view = await served.catalogue_approval_view(request)
        assert view == await harness.fake.approval_view(run, "demo", 1, request.body())
        assert view.content_hash == catalogue_import_hash(
            slug="demo",
            document_digest=catalogue_entry().document_digest,
            operations=("repos/list-for-org",),
            connection_id=None,
            for_target_id="agt_x",
        )
        other = request.model_copy(
            update={"confirmed_target": TargetRef(kind="api_catalogue_entry", id="other")}
        )
        with pytest.raises(ApiError) as refused:
            await served.catalogue_approval_view(other)
        assert refused.value.code == "auth.forbidden"
        serving_another = request.model_copy(update={"operation_id": "importApiFromCatalogue"})
        with pytest.raises(ApiError) as not_served:
            await served.catalogue_approval_view(serving_another)
        assert not_served.value.code == "auth.forbidden"
        for missing in ("operation_id", "confirmed_target"):
            fields = request.model_dump()
            del fields[missing]
            with pytest.raises(ValidationError):
                CatalogueApprovalViewRequest.model_validate(fields)
        stale = request.model_copy(update={"revision": 2})
        with pytest.raises(ApiError) as moved:
            await served.catalogue_approval_view(stale)
        assert moved.value.code == "pending_action.changed_since_approval"
    finally:
        current_tenant_context.reset(token)
