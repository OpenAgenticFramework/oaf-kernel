# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runner check problems (M10; phase 2 Gaps G21).

The runner check answers a list of these codes; each has the message key ``runner.problem.<code>``
in both catalogues, which the setup screen and the operator API show.

``isolation_not_checked`` is not a breach: the runner could not test whether boxes are isolated
from a target (no address for it, a loopback address, nothing accepting on it from the runner's
own side, or a probe that could not run). It is still a problem, so the check is not ``ok``; a
target that could not be checked is never a pass (oaf-runner#14).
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
    "isolation_not_checked",
]

RUNNER_PROBLEM_CODES: tuple[RunnerProblemCode, ...] = get_args(RunnerProblemCode)


def runner_problem_key(code: RunnerProblemCode) -> str:
    """The message key of ``code`` in ``messages/en.json`` and ``messages/es.json``."""
    if code not in RUNNER_PROBLEM_CODES:
        raise ValueError(f"not a runner problem code: {code!r}")
    return f"runner.problem.{code}"
