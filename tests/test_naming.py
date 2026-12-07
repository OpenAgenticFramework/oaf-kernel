# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf_kernel.naming.mcp_tool_name`` (P3-0a; glue M12 section 2b, P3S-19)."""

import pytest

from oaf_kernel.naming import MCP_TOOL_NAME_PATTERN, MCP_TOOL_SLUG_MAX, mcp_tool_name

ID = "agt_0190f6a1b2c3d4e5f60718293a4b5c6d"


def test_mcp_tool_name_is_stable_slug_with_id_suffix():
    # The contract's own example, with its short id.
    assert mcp_tool_name("Lead Scorer (ES)", "agt_0190f6a1b2c3d4e5") == "lead_scorer_es_c3d4e5"
    assert mcp_tool_name("Lead Scorer (ES)", ID) == "lead_scorer_es_4b5c6d"
    assert mcp_tool_name("Lead Scorer (ES)", ID) == mcp_tool_name("Lead Scorer (ES)", ID)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Clasificación de órdenes", "clasificacion_de_ordenes_4b5c6d"),
        ("  --Support__bot!!  ", "support_bot_4b5c6d"),
        ("42 answers", "agent_42_answers_4b5c6d"),
        ("", "agent_4b5c6d"),
        ("日本語", "agent_4b5c6d"),
        ("ÅNGSTRÖM", "angstrom_4b5c6d"),
    ],
)
def test_mcp_tool_name_slug_rules(name, expected):
    assert mcp_tool_name(name, ID) == expected


def test_mcp_tool_name_caps_the_slug_at_48_and_never_ends_it_with_a_separator():
    name = "a" * 47 + " b" + "c" * 40
    result = mcp_tool_name(name, ID)
    slug = result.removesuffix("_4b5c6d")
    assert len(slug) <= MCP_TOOL_SLUG_MAX
    assert slug == "a" * 47  # the cut fell on the separator, which is dropped
    assert len(mcp_tool_name("x" * 200, ID)) == MCP_TOOL_SLUG_MAX + 7


@pytest.mark.parametrize(
    "name", ["Lead Scorer (ES)", "x" * 300, "9", "_", "Ünïcödé — tool", "a.b/c\\d", "\n\t"]
)
def test_mcp_tool_name_always_matches_the_pattern(name):
    assert MCP_TOOL_NAME_PATTERN.fullmatch(mcp_tool_name(name, ID))


def test_mcp_tool_name_lower_cases_the_id_suffix():
    assert mcp_tool_name("x", "agt_ABCDEF").endswith("_abcdef")


@pytest.mark.parametrize(
    "bad_id", ["", "agt_", "agt_12345", "0190f6a1b2c3", "agt_zzzzzz", "_abcdef"]
)
def test_mcp_tool_name_refuses_an_id_without_six_hex(bad_id):
    with pytest.raises(ValueError):
        mcp_tool_name("x", bad_id)
