# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The approval rule (M05 section 2 ``ApprovalPolicy``; design 6.5).

One pure function, evaluated only by M09's ``begin_operation``, the one approval gate. Engines and
tools never call it to decide anything themselves.

- A ``read`` tool never needs approval.
- A ``write_act`` tool needs approval unless its use turned approval off; and after the run has
  read untrusted input it needs approval **even if turned off**, unless the use marks the tool
  "safe after untrusted input".
"""

from oaf_kernel.contracts.m05_tools import ToolDescriptor, ToolUseSetting

__all__ = ["approval_required"]


def approval_required(tool: ToolDescriptor, use: ToolUseSetting, run_read_untrusted: bool) -> bool:
    """Whether calling ``tool`` under ``use`` needs a person's approval now (6.5)."""
    if tool.effect == "read":
        return False
    return (not use.approval_off) or (run_read_untrusted and not use.safe_after_untrusted)
