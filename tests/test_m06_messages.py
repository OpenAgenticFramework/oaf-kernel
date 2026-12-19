# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M06 (agents) error codes: contract section 5, every row, typed by hand.

Section 5 lists thirty-one codes. The slice (oaf-kernel#118) added eight, slices 3 and 4 three
(S30-8), and P3-0c (oaf-kernel#28) the rest, so the table below is the whole of section 5 and the
module's ``ERROR_CODES`` must equal it. OpenAgenticFramework#597 added
``agent.change_needs_approval`` and OpenAgenticFramework#35 ``agent.migration_refused``.
"""

import pytest

from oaf_kernel.contracts.m06_agents import ERROR_CODES
from oaf_kernel.errors import assert_known_code, load_messages

M06_CODES: tuple[tuple[str, int, str, str], ...] = (
    (
        "agent.not_found",
        404,
        "Agent not found.",
        "No se encontró el agente.",
    ),
    (
        "agent.not_published",
        409,
        "This agent is not published.",
        "Este agente no está publicado.",
    ),
    (
        "agent.published_read_only",
        409,
        "A published agent cannot be edited. Stop it or make a copy first.",
        "Un agente publicado no se puede editar. Detenlo o haz una copia primero.",
    ),
    (
        "agent.change_needs_approval",
        409,
        "This change needs a person's approval first.",
        "Este cambio necesita primero la aprobación de una persona.",
    ),
    (
        "agent.migration_refused",
        409,
        "This agent cannot move to that release: something it uses is missing there.",
        "Este agente no puede pasar a esa versión: falta algo que usa.",
    ),
    (
        "agent.locked",
        409,
        "Someone else is editing this agent.",
        "Otra persona está editando este agente.",
    ),
    (
        "agent.lock_not_held",
        409,
        "Open the agent for editing first.",
        "Primero abre el agente para editarlo.",
    ),
    (
        "agent.stale_draft",
        412,
        "The agent changed since you opened it. Reload it.",
        "El agente cambió desde que lo abriste. Vuelve a cargarlo.",
    ),
    # Three causes share this code and only one is the engine's, so the shared text names no
    # layer; the per-reason keys are in test_setting_reasons (oaf-kernel#343).
    (
        "agent.setting_unsupported",
        400,
        "This setting is not available for this agent.",
        "Este ajuste no está disponible para este agente.",
    ),
    (
        "agent.model_lacks_capability",
        400,
        "The chosen model cannot do what this agent needs.",
        "El modelo elegido no puede hacer lo que este agente necesita.",
    ),
    # Slices 3 and 4 (S30-1, S30-8): ``thread.key_invalid`` is new; the other two are existing
    # section 5 rows the threads subset raises.
    (
        "thread.not_found",
        404,
        "Conversation not found.",
        "No se encontró la conversación.",
    ),
    (
        "thread.key_invalid",
        400,
        "A conversation key must be 1 to 120 letters, digits or the characters . _ : -",
        "Una clave de conversación debe tener de 1 a 120 letras, dígitos o los caracteres . _ : -",
    ),
    (
        "agent.memory_off",
        409,
        "Conversation memory is off for this agent.",
        "La memoria de conversación está desactivada para este agente.",
    ),
    # P3-0c (oaf-kernel#28): the rest of section 5.
    (
        "agent.version_not_found",
        404,
        "That version of the agent does not exist.",
        "Esa versión del agente no existe.",
    ),
    ("agent.specialisation_not_found", 400, "Unknown agent type.", "Tipo de agente desconocido."),
    (
        "agent.referenced",
        409,
        "This agent is used by published work and cannot be deleted.",
        "Este agente lo usa trabajo publicado y no se puede eliminar.",
    ),
    (
        "agent.tests_failed",
        409,
        "The agent's tests failed, so it was not published.",
        "Las pruebas del agente fallaron, así que no se publicó.",
    ),
    (
        "agent.child_not_published",
        409,
        "An agent this agent uses is not published.",
        "Un agente que usa este agente no está publicado.",
    ),
    (
        "agent.knowledge_not_ready",
        409,
        "The agent's knowledge is still being prepared.",
        "El conocimiento del agente aún se está preparando.",
    ),
    (
        "agent.notes_off",
        409,
        "Notes are off for this agent.",
        "Las notas están desactivadas para este agente.",
    ),
    (
        "agent.run_data_not_kept",
        409,
        "That run kept only its summary, so its data cannot be used.",
        "Esa ejecución solo guardó su resumen, así que sus datos no se pueden usar.",
    ),
    (
        "agent.allowed_host_invalid",
        400,
        "An allowed host must be a public address or name, not a private or platform one.",
        "Un host permitido debe ser una dirección o nombre público, no uno privado ni de la "
        "plataforma.",
    ),
    (
        "agent.confirmation_required",
        403,
        "A person must confirm this before the assistant can do it.",
        "Una persona debe confirmar esto antes de que el asistente pueda hacerlo.",
    ),
    (
        "agent.template_conflict",
        409,
        "This agent was edited in this workspace, so the template update cannot replace it.",
        "Este agente se editó en este espacio de trabajo, así que la actualización de la "
        "plantilla no puede reemplazarlo.",
    ),
    (
        "knowledge.set_not_found",
        404,
        "Knowledge set not found.",
        "No se encontró el conjunto de conocimiento.",
    ),
    (
        "knowledge.source_not_found",
        404,
        "Knowledge source not found.",
        "No se encontró la fuente de conocimiento.",
    ),
    (
        "knowledge.set_immutable",
        409,
        "This knowledge set is finished and cannot change.",
        "Este conjunto de conocimiento está terminado y no puede cambiar.",
    ),
    (
        "knowledge.vector_model_mismatch",
        400,
        "The query was embedded with a different model than the knowledge.",
        "La consulta se vectorizó con un modelo distinto al del conocimiento.",
    ),
    ("note.not_found", 404, "Note not found.", "No se encontró la nota."),
    ("agent_test.not_found", 404, "Test not found.", "No se encontró la prueba."),
    (
        "agent_test.invalid_assertion",
        400,
        "This test check is not valid.",
        "Esta comprobación de la prueba no es válida.",
    ),
    (  # OpenAgenticFramework#55: host grants
        "agent.host_grant_not_found",
        404,
        "This agent has no saved permission for that site.",
        "Este agente no tiene un permiso guardado para ese sitio.",
    ),
)

_IDS = [code for code, _, _, _ in M06_CODES]


def test_the_table_has_the_thirty_two_section_5_codes_once_each():
    assert len(_IDS) == 32
    assert len(set(_IDS)) == 32


@pytest.mark.parametrize(("code", "status", "en", "es"), M06_CODES, ids=_IDS)
def test_every_m06_code_has_exact_en_and_es(code: str, status: int, en: str, es: str):
    en_messages, es_messages = load_messages("en"), load_messages("es")
    assert code in en_messages, f"{code} is missing from en.json"
    assert code in es_messages, f"{code} is missing from es.json"
    assert en_messages[code] == en, f"{code}: en text differs from the contract"
    assert es_messages[code] == es, f"{code}: es text differs from the contract"
    assert_known_code(code)


@pytest.mark.parametrize(("code", "status", "en", "es"), M06_CODES, ids=_IDS)
def test_every_m06_code_carries_its_rows_status(code: str, status: int, en: str, es: str):
    assert ERROR_CODES[code] == status, f"{code}: status differs from the contract"


@pytest.mark.parametrize(("code", "status", "en", "es"), M06_CODES, ids=_IDS)
def test_m06_es_differs_from_en(code: str, status: int, en: str, es: str):
    assert en != es
    assert load_messages("en")[code] != load_messages("es")[code]


def test_the_module_table_is_the_whole_of_section_5():
    assert sorted(ERROR_CODES) == sorted(_IDS)
