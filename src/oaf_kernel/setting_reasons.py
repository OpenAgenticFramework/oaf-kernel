# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Why a setting was refused (M06; oaf-kernel#343).

``agent.setting_unsupported`` is raised for three causes, and only one of them is about the
engine: the installation's flag is off (an operator acts), the agent's engine does not list the
setting (the builder acts, relayed from ``engine.setting_unsupported``), or a stored value is the
wrong shape (nobody acts; it is a fault). So the code's shared message names no layer, and a cause
that has something useful to say gets its own message key, ``agent.setting_unsupported.<reason>``,
the way ``runner.problem.<token>`` gives the runner check one key per problem.

The discriminator is the ``details.reason`` the raising service puts on the error. That set belongs
to the service, not to the kernel, so a reason with no message of its own is not an error here:
:func:`setting_unsupported_key` falls back to the shared key. ``runner_problem_key`` raises on an
unknown code because there the kernel owns the whole list; here it does not.
"""

from typing import Literal, get_args

__all__ = [
    "SETTING_UNSUPPORTED_CODE",
    "SETTING_UNSUPPORTED_REASONS",
    "SettingUnsupportedReason",
    "setting_unsupported_key",
]

SETTING_UNSUPPORTED_CODE = "agent.setting_unsupported"

SettingUnsupportedReason = Literal["installation_setting_off"]
"""The reasons that have a message of their own in both catalogues."""

SETTING_UNSUPPORTED_REASONS: tuple[SettingUnsupportedReason, ...] = get_args(
    SettingUnsupportedReason
)


def setting_unsupported_key(reason: str | None) -> str:
    """The best message key for ``reason``: its own if it has one, else the shared code.

    ``reason`` is ``error.details.get("reason")`` as it arrives, so ``None`` and a token this
    version of the kernel does not know both answer the shared key rather than raising.
    """
    if reason in SETTING_UNSUPPORTED_REASONS:
        return f"{SETTING_UNSUPPORTED_CODE}.{reason}"
    return SETTING_UNSUPPORTED_CODE
