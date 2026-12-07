# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What a refused quick agent says (M08 section 3 step 6; OpenAgenticFramework#769).

``workflow.quick_agent_invalid`` carried only the node and the provider's or engine's code
(P4S-24). On the assistant bench (task ``classify_inbound_email``) a publish was refused twice that
way and the assistant could not tell which of the step's settings to change, so it changed things
blindly until its budget ran out. The refusal's ``details`` now name, besides ``node_id`` and
``cause``:

- ``setting``: the path in the node's settings at fault, such as ``quick_agent.model`` or
  ``quick_agent.settings.temperature``;
- ``reason``: the rule it broke, one of ``QUICK_AGENT_RULES``;
- for ``unsupported`` only, ``unsupported`` (every engine setting the pinned minimal engine
  refused, by name) and ``supported`` (the names it takes), so one change fixes them all.

A key the caller wrote is named only when it is a plain name (dots allowed, as in
``memory.conversation``) of at most 48 characters; any other is said as its parent, so a refusal
never repeats free text. M4 answering ``platform.unavailable`` or any ``auth.*`` code could not or
would not answer this caller, which is not the node's fault: ``passes_through`` says so, and the
caller raises it as it came. M4 is asked as the person (the assistant's ``run`` is asked as its
user), as M6 asks it for an agent's model at publish: M4's ``get_provider`` admits no ``run``.
"""

import re
from collections.abc import Sequence
from typing import Any, Literal, get_args

from pydantic import ValidationError

from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.errors import ApiError

__all__ = [
    "QUICK_AGENT_RULES",
    "QuickAgentRule",
    "passes_through",
    "quick_agent_engine_not_found",
    "quick_agent_invalid",
    "quick_agent_refusal",
    "quick_agent_shape_refusal",
]

QuickAgentRule = Literal[
    "required",  # the setting is missing
    "invalid",  # the setting is not the shape QuickAgent takes
    "not_allowed",  # a key QuickAgent does not have
    "not_found",  # the model or provider is not in this workspace's catalogue
    "unsupported",  # an engine setting the pinned minimal engine does not take
    "provider_unsupported",  # the model's provider speaks a protocol the engine cannot
    "engine_not_found",  # the release ships no minimal engine at the version to check against
]
QUICK_AGENT_RULES: tuple[QuickAgentRule, ...] = get_args(QuickAgentRule)

_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,47}")


def passes_through(exc: ApiError) -> bool:
    """M4's answer is about the caller or the platform, not the node: raise it unchanged."""
    return exc.code == "platform.unavailable" or exc.code.startswith("auth.")


def quick_agent_invalid(
    node_id: str, cause: str, setting: str, reason: QuickAgentRule, **more: Any
) -> ApiError:
    """``workflow.quick_agent_invalid`` naming the step, the setting, the rule and the cause."""
    return ApiError(
        "workflow.quick_agent_invalid",
        status=400,
        details={"node_id": node_id, "cause": cause, "setting": setting, "reason": reason, **more},
    )


def _path(base: str, parts: Sequence[Any]) -> str:
    said = [base]
    for part in parts:
        if not (isinstance(part, str) and _KEY.fullmatch(part)):
            break
        said.append(part)
    return ".".join(said)


def quick_agent_shape_refusal(node_id: str, sent: Any, exc: ValidationError) -> ApiError:
    """The first thing wrong with the shape of ``quick_agent`` (``sent``): a missing setting is
    ``required``, a key QuickAgent has not is ``not_allowed``, anything else ``invalid``."""
    if sent is None:
        return quick_agent_invalid(node_id, "request.validation", "quick_agent", "required")
    first = exc.errors()[0]
    kind = first["type"]
    reason: QuickAgentRule = "invalid"
    if kind == "missing":
        reason = "required"
    elif kind == "extra_forbidden":
        reason = "not_allowed"
    return quick_agent_invalid(
        node_id, "request.validation", _path("quick_agent", first["loc"]), reason
    )


def quick_agent_refusal(node_id: str, exc: ApiError, engine: EngineDescriptor | None) -> ApiError:
    """M4's or M7's refusal ``exc`` as the setting it is about and the rule it broke."""
    if exc.code == "engine.setting_unsupported":
        refused = sorted(str(n) for n in exc.details.get("settings", ()))
        named = [n for n in refused if _KEY.fullmatch(n)]
        return quick_agent_invalid(
            node_id,
            exc.code,
            f"quick_agent.settings.{named[0]}" if named else "quick_agent.settings",
            "unsupported",
            unsupported=named,
            supported=sorted(engine.supported_settings) if engine is not None else [],
        )
    if exc.code == "engine.provider_unsupported":
        return quick_agent_invalid(
            node_id, exc.code, "quick_agent.model.provider_id", "provider_unsupported"
        )
    if exc.code == "provider.not_found":
        return quick_agent_invalid(node_id, exc.code, "quick_agent.model.provider_id", "not_found")
    if exc.code == "model.not_found":
        return quick_agent_invalid(node_id, exc.code, "quick_agent.model", "not_found")
    return quick_agent_invalid(node_id, exc.code, "quick_agent.model", "invalid")


def quick_agent_engine_not_found(node_id: str) -> ApiError:
    """No minimal engine at the version this node would run on."""
    return quick_agent_invalid(node_id, "engine.not_found", "quick_agent", "engine_not_found")
