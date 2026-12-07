# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runner check problems (M10; phase 2 Gaps G21).

The runner check answers a list of these codes; each has the message key ``runner.problem.<code>``
in both catalogues, which the setup screen and the operator API show.
"""

from typing import Literal, get_args

__all__ = ["RUNNER_PROBLEM_CODES", "RunnerProblemCode", "runner_problem_key"]

RunnerProblemCode = Literal[
    "docker_unreachable",
    "isolated_network_unavailable",
    "box_image_missing",
    "box_start_failed",
    "box_reached_database",
    "box_reached_internal_listener",
    "box_reached_host",
    "box_reached_other_box",
    "broker_unreachable",
    "box_privileged",
]

RUNNER_PROBLEM_CODES: tuple[RunnerProblemCode, ...] = get_args(RunnerProblemCode)


def runner_problem_key(code: RunnerProblemCode) -> str:
    """The message key of ``code`` in ``messages/en.json`` and ``messages/es.json``."""
    if code not in RUNNER_PROBLEM_CODES:
        raise ValueError(f"not a runner problem code: {code!r}")
    return f"runner.problem.{code}"
