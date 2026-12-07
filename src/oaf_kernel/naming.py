# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The agent's MCP tool name (glue M12 section 2b; ``rulings.md`` P3S-19, README C85; plan Gap 9).

The rule is fixed in the kernel now although the MCP server is M12's in phase 5, so the name an
agent profile shows is the name ``list_tools`` will serve. M06 hides the profile row until the
installation reports an MCP server; the name itself always comes from here.

``mcp_tool_name(agent_name, agent_id)`` is a lower-case ASCII slug of the name with ``_``
separators, at most 48 characters, then ``_`` and the last 6 hex characters of the id, matching
``MCP_TOOL_NAME_PATTERN``. Two points the rule does not spell out, decided here:

- **Letters outside ASCII** are folded to their base letter where Unicode has one (``é`` → ``e``)
  and otherwise treated as separators, so a Spanish name keeps its words.
- **A slug that does not start with a letter** (empty, or starting with a digit) is prefixed with
  ``agent``, so every name matches the pattern's ``^[a-z]``.
"""

import re
import unicodedata

__all__ = ["MCP_TOOL_NAME_PATTERN", "MCP_TOOL_SLUG_MAX", "mcp_tool_name"]

MCP_TOOL_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
MCP_TOOL_SLUG_MAX = 48
_ID_SUFFIX_HEX = 6
_ID = re.compile(r"^[a-z][a-z0-9]*_([0-9a-fA-F]{6,})$")
_NOT_SLUG = re.compile(r"[^a-z0-9]+")


def _slug(name: str) -> str:
    folded = unicodedata.normalize("NFKD", name)
    ascii_only = "".join(ch for ch in folded if not unicodedata.combining(ch)).lower()
    slug = _NOT_SLUG.sub("_", ascii_only).strip("_")
    if not slug[:1].isalpha():
        slug = f"agent_{slug}".rstrip("_")
    return slug[:MCP_TOOL_SLUG_MAX].rstrip("_")


def mcp_tool_name(agent_name: str, agent_id: str) -> str:
    """The MCP tool name of the agent ``agent_id`` called ``agent_name``.

    Stable for a given name and id. Raises ``ValueError`` when ``agent_id`` is not a prefixed id
    whose hex part has at least six characters.
    """
    match = _ID.fullmatch(agent_id)
    if match is None:
        raise ValueError("agent_id must be a prefixed id with a hex part of at least 6 characters")
    name = f"{_slug(agent_name)}_{match.group(1)[-_ID_SUFFIX_HEX:].lower()}"
    if not MCP_TOOL_NAME_PATTERN.fullmatch(name):  # pragma: no cover - the slug rules make this so
        raise AssertionError(f"mcp_tool_name produced {name!r}")
    return name
