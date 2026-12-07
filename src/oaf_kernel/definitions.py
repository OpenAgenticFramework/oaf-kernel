# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The pinned references a published definition carries: one agent or workflow version, or one tool.

Source: the glue repository's ``docs/architecture/rules.md`` Gap 10 and ``rulings.md`` *Phase 3
start* P3S-20 (README C86): the type is ``DefinitionVersionRef(kind, id, version >= 1)``, frozen,
and ``PinnedRef = DefinitionVersionRef | ToolPin``, where ``ToolPin`` carries the shape of M05's
``PinnedTool``. Every contract that pins a reference names these types rather than inventing its
own: M06 (whose ``AgentVersionRef`` becomes a ``DefinitionVersionRef`` with ``kind="agent"`` in
P3-0c), M08 in phase 4, and M09's ``DefinitionRef``, whose conversion helpers
(``to_definition_ref``, ``DefinitionRef.to_version_ref``) take this type.

``ToolPin`` is defined here and only here. M09 imported it first and still re-exports it under the
same name, and M05's ``PinnedTool`` is the same class, so there is one answer to "what a pin is".
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = ["DefinitionVersionRef", "PinnedDefinitionKind", "PinnedRef", "ToolPin"]

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

#: What a definition-version reference can name. The other run kinds of M09's ``DefinitionKind``
#: (quick agents, diagnostics, the assistant, system tasks) have no published version to pin.
PinnedDefinitionKind = Literal["agent", "workflow"]


class DefinitionVersionRef(BaseModel):
    """One published version of one agent or workflow. Compares and hashes by value, so a set of
    pins means what it says."""

    model_config = _MODEL

    kind: PinnedDefinitionKind
    id: str = Field(min_length=1)  # agt_… for an agent
    version: int = Field(ge=1, strict=True)


class ToolPin(BaseModel):
    """One schema version of one tool, pinned at publish (the phase 3 plan's shape, M05
    ``PinnedTool``). A built-in tool has no package: ``package``, ``package_version`` and
    ``identity_digest`` are ``None``."""

    model_config = _MODEL

    package: str | None
    package_version: str | None
    tool_id: str
    schema_version: int = Field(ge=1)
    identity_digest: str | None


#: Everything a published version can pin: another definition's version, or a tool.
PinnedRef = DefinitionVersionRef | ToolPin
