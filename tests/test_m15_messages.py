# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15 (meta assistant) error codes: contract section 5, every row, typed by hand.

Section 5 lists twelve codes; ``assistant.onboarding_question_limit`` is the additive one of
Gaps 7, and ``assistant.not_assistant_run`` was added on 2026-11-20 (glue#377). The table below
is the whole of section 5 and the module's ``ERROR_CODES`` must equal it.
"""

import pytest

from oaf_kernel.contracts.m15_assistant import ERROR_CODES
from oaf_kernel.errors import assert_known_code, load_messages

M15_CODES: tuple[tuple[str, int, str, str], ...] = (
    (
        "assistant.needs_provider",
        409,
        "Add an AI provider first so the assistant can talk.",
        "Agrega primero un proveedor de IA para que el asistente pueda hablar.",
    ),
    (
        "assistant.model_cannot_use_tools",
        409,
        "This model can't use tools, so it can't build for you. Pick another.",
        "Este modelo no puede usar herramientas, así que no puede construir por ti. Elige otro.",
    ),
    (
        "assistant.mode_unavailable",
        400,
        "The assistant can't do that yet.",
        "El asistente aún no puede hacer eso.",
    ),
    (
        "assistant.target_not_found",
        404,
        "The assistant could not find what you asked about.",
        "El asistente no encontró lo que pediste.",
    ),
    (
        "assistant.conversation_not_found",
        404,
        "Conversation not found.",
        "No se encontró la conversación.",
    ),
    (
        "assistant.conversation_closed",
        409,
        "This conversation has ended. Start a new one.",
        "Esta conversación terminó. Empieza una nueva.",
    ),
    ("assistant.change_not_found", 404, "Change not found.", "No se encontró el cambio."),
    (
        "assistant.change_superseded",
        409,
        "Changed since — can't undo. Ask the assistant for the change instead.",
        "Cambió desde entonces: no se puede deshacer. Pide el cambio al asistente.",
    ),
    (
        "assistant.change_not_recorded",
        409,
        "That change was not made by this assistant, so it was not recorded.",
        "Ese cambio no lo hizo este asistente, así que no se registró.",
    ),
    (
        "assistant.change_not_undoable",
        409,
        "This change cannot be undone.",
        "Este cambio no se puede deshacer.",
    ),
    (
        "assistant.onboarding_question_limit",
        409,
        "The onboarding wizard asks at most five questions.",
        "El asistente de bienvenida hace como máximo cinco preguntas.",
    ),
    (
        "assistant.not_assistant_run",
        409,
        "That run is not an assistant run, so it has no assistant definition.",
        "Esa ejecución no es una ejecución del asistente, así que no tiene definición del "
        "asistente.",
    ),
    (
        "assistant.build_switch_unavailable",
        409,
        # The contract's text since OpenAgenticFramework#634 (glue#636).
        "Without asking is only for building or changing an agent or workflow.",
        "Sin preguntar es solo para construir o cambiar un agente o un flujo de trabajo.",
    ),
    (
        "assistant.turn_budget_reached",
        409,
        "The assistant reached its limit of changes or test runs for this message. Tell it how "
        "to continue.",
        "El asistente llegó a su límite de cambios o pruebas para este mensaje. Dile cómo seguir.",
    ),
)

_IDS = [code for code, _, _, _ in M15_CODES]


def test_the_table_has_the_fourteen_section_5_codes_once_each():
    assert len(_IDS) == 14
    assert len(set(_IDS)) == 14


@pytest.mark.parametrize(("code", "status", "en", "es"), M15_CODES, ids=_IDS)
def test_every_m15_code_has_exact_en_and_es(code: str, status: int, en: str, es: str):
    en_messages, es_messages = load_messages("en"), load_messages("es")
    assert en_messages.get(code) == en, f"{code}: en text differs from the contract"
    assert es_messages.get(code) == es, f"{code}: es text differs from the contract"
    assert en != es
    assert_known_code(code)


@pytest.mark.parametrize(("code", "status", "en", "es"), M15_CODES, ids=_IDS)
def test_every_m15_code_carries_its_rows_status(code: str, status: int, en: str, es: str):
    assert ERROR_CODES[code] == status, f"{code}: status differs from the contract"


def test_the_module_table_is_the_whole_of_section_5():
    assert sorted(ERROR_CODES) == sorted(_IDS)
