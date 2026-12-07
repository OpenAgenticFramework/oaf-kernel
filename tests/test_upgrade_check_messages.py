# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Upgrade check problems (M17; oaf-api#35): twelve ``upgrade_check.<code>`` keys in en and es.

oaf-api's ``upgrade_check_problems`` emits each code with ``message_key`` and ``params``; the UI
fills the template's ``{name}`` placeholders from ``params``. So the two languages must name the
same placeholders, and each template may name only params that oaf-api sends for that code.
"""

import string

from oaf_kernel.errors import load_messages

# Typed by hand from oaf-api's ``upgrade_check_problems``: code -> the params it may send.
# ``failed`` sends ``summary``, which its template deliberately does not show.
PARAMS: dict[str, set[str]] = {
    "not_finished": set(),
    "interrupted": set(),
    "roles_not_this_release": {"finding"},
    "insufficient_space": {"free_bytes", "required_bytes"},
    "free_space_unknown": {"required_bytes"},
    "migrate_failed": {"step", "module"},
    "guard_failed": {"module"},
    "checks_did_not_run": set(),
    "guard_finding": {"finding"},
    "module_edge_finding": {"finding"},
    "scratch_database_left_behind": {"database"},
    "failed": set(),
}


def _placeholders(template: str) -> set[str]:
    return {name for _, name, _, _ in string.Formatter().parse(template) if name is not None}


def test_exactly_the_twelve_codes_in_both_languages():
    for language in ("en", "es"):
        keys = {k for k in load_messages(language) if k.startswith("upgrade_check.")}
        assert keys == {f"upgrade_check.{c}" for c in PARAMS}, language


def test_placeholders_match_across_languages_and_the_params_sent():
    en, es = load_messages("en"), load_messages("es")
    for code, params in PARAMS.items():
        key = f"upgrade_check.{code}"
        assert en[key].strip() and es[key].strip(), key
        assert _placeholders(en[key]) == _placeholders(es[key]), key
        assert _placeholders(en[key]) == params, key
