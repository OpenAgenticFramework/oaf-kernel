# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``agent.setting_unsupported``'s texts, and the per-reason key (oaf-kernel#343).

``agent.setting_unsupported`` is raised for three causes: the installation's flag is off, the
agent's engine does not list the setting, and a stored value is the wrong shape. Only the middle
one is about the engine, so the shared text may not name it; the installation cause gets its own
message keyed off ``details.reason``, the way ``runner.problem.<token>`` is keyed off the runner
check's problem code.

Every text here is typed by hand and never read back from the catalogue.
"""

import pytest

from oaf_kernel.errors import assert_known_code, load_messages
from oaf_kernel.setting_reasons import (
    SETTING_UNSUPPORTED_CODE,
    SETTING_UNSUPPORTED_REASONS,
    SettingUnsupportedReason,
    setting_unsupported_key,
)

AGENT_SETTING_UNSUPPORTED = (
    "This setting is not available for this agent.",
    "Este ajuste no está disponible para este agente.",
)

# The engine cause keeps its own code, and there the engine genuinely is the cause. Pinned here
# as well as in test_m07_messages so a sweep over both codes cannot pass.
ENGINE_SETTING_UNSUPPORTED = (
    "This engine does not support that setting.",
    "Este motor no admite ese ajuste.",
)

REASON_TEXTS: dict[str, tuple[str, str]] = {
    "installation_setting_off": (
        "This setting is turned off on this installation. An operator can turn it on by setting"
        " OAF_AGENT_INPUT_SCHEMA=true.",
        "Este ajuste está desactivado en esta instalación. Un operador puede activarlo definiendo"
        " OAF_AGENT_INPUT_SCHEMA=true.",
    ),
}


def test_the_shared_text_names_no_layer_a_reader_cannot_act_on():
    en, es = load_messages("en"), load_messages("es")
    for text in (en[SETTING_UNSUPPORTED_CODE], es[SETTING_UNSUPPORTED_CODE]):
        lowered = text.lower()
        assert "engine" not in lowered, text
        assert "motor" not in lowered, text


def test_the_shared_text_is_the_one_typed_here():
    en, es = load_messages("en"), load_messages("es")
    assert (en[SETTING_UNSUPPORTED_CODE], es[SETTING_UNSUPPORTED_CODE]) == AGENT_SETTING_UNSUPPORTED
    assert SETTING_UNSUPPORTED_CODE == "agent.setting_unsupported"
    assert_known_code(SETTING_UNSUPPORTED_CODE)


def test_the_engine_code_still_names_the_engine():
    en, es = load_messages("en"), load_messages("es")
    assert (en["engine.setting_unsupported"], es["engine.setting_unsupported"]) == (
        ENGINE_SETTING_UNSUPPORTED
    )
    assert "engine" in en["engine.setting_unsupported"].lower()
    assert "motor" in es["engine.setting_unsupported"].lower()


def test_the_reasons_are_the_ones_with_a_message_of_their_own():
    from typing import get_args

    assert SETTING_UNSUPPORTED_REASONS == get_args(SettingUnsupportedReason)
    assert set(SETTING_UNSUPPORTED_REASONS) == set(REASON_TEXTS)


@pytest.mark.parametrize("reason", sorted(REASON_TEXTS), ids=sorted(REASON_TEXTS))
def test_every_reason_has_its_own_en_and_es(reason: str):
    en, es = load_messages("en"), load_messages("es")
    key = setting_unsupported_key(reason)
    assert key == f"{SETTING_UNSUPPORTED_CODE}.{reason}"
    assert (en[key], es[key]) == REASON_TEXTS[reason], reason


def test_the_installation_reason_names_the_operator_and_the_flag():
    en, es = load_messages("en"), load_messages("es")
    key = setting_unsupported_key("installation_setting_off")
    assert "OAF_AGENT_INPUT_SCHEMA" in en[key] and "OAF_AGENT_INPUT_SCHEMA" in es[key]
    assert "operator" in en[key].lower() and "operador" in es[key].lower()


@pytest.mark.parametrize("reason", [None, "", "engine_lacks_setting", "runner.problem"])
def test_a_reason_with_no_message_of_its_own_falls_back_to_the_shared_key(reason: str | None):
    assert setting_unsupported_key(reason) == SETTING_UNSUPPORTED_CODE


def test_no_other_per_reason_key_is_in_the_catalogues():
    prefix = f"{SETTING_UNSUPPORTED_CODE}."
    for language in ("en", "es"):
        keys = {k for k in load_messages(language) if k.startswith(prefix)}
        assert keys == {prefix + r for r in REASON_TEXTS}, language


# --- through the real rendering path (oaf-kernel#344 review round) --------------------------
#
# Every test above calls ``setting_unsupported_key`` directly, and all of them passed while the
# catalogue entry was unreachable: ``error_body`` looked up the bare code, so an API response
# carried the generic message and the new entry was never rendered anywhere. These exercise the
# path a caller actually gets, and each one fails if the wiring is removed.


def test_the_installation_cause_renders_its_own_message_through_error_body() -> None:
    from oaf_kernel.errors import error_body

    body = error_body(
        SETTING_UNSUPPORTED_CODE,
        language="en",
        request_id="req_test",
        details={"reason": "installation_setting_off"},
    )["error"]
    assert body["message_key"] == f"errors.{SETTING_UNSUPPORTED_CODE}.installation_setting_off"
    # The specific text, not the shared one: the whole point of the entry.
    shared = error_body(SETTING_UNSUPPORTED_CODE, language="en", request_id="r")["error"]["message"]
    assert body["message"] != shared
    assert body["message"]
    # The CODE must not vary by cause: consumers match on it, so that would be a contract change.
    assert body["code"] == SETTING_UNSUPPORTED_CODE


def test_both_catalogues_carry_the_specific_message() -> None:
    from oaf_kernel.errors import error_body

    details = {"reason": "installation_setting_off"}
    for language in ("en", "es"):
        body = error_body(
            SETTING_UNSUPPORTED_CODE, language=language, request_id="r", details=details
        )["error"]
        shared = error_body(SETTING_UNSUPPORTED_CODE, language=language, request_id="r")["error"]
        assert body["message"] != shared["message"], language
        assert body["message"], language


def test_an_unknown_or_absent_reason_renders_the_shared_message() -> None:
    """The case that must NOT get the specific message, so this cannot become a check that gives
    every setting refusal the installation text."""
    from oaf_kernel.errors import error_body

    shared = error_body(SETTING_UNSUPPORTED_CODE, language="en", request_id="r")["error"]
    for details in (None, {}, {"reason": None}, {"reason": "a_reason_this_kernel_does_not_know"}):
        body = error_body(SETTING_UNSUPPORTED_CODE, language="en", request_id="r", details=details)[
            "error"
        ]
        assert body["message_key"] == f"errors.{SETTING_UNSUPPORTED_CODE}", details
        assert body["message"] == shared["message"], details


def test_another_code_carrying_a_reason_is_untouched() -> None:
    """The hook is a table, so a code that is not in it must render exactly as before even when its
    details happen to carry a ``reason``."""
    from oaf_kernel.errors import error_body

    body = error_body(
        "request.validation",
        language="en",
        request_id="r",
        details={"reason": "installation_setting_off"},
    )["error"]
    assert body["message_key"] == "errors.request.validation"
