# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M09 (orchestrator) error codes: contract section 5, typed here by hand.

The table is a literal on purpose. It is never read back from the catalogue, so a code
deleted from ``en.json`` or a changed character in ``es.json`` fails this test.
``run.event_cursor_invalid`` is left out: oaf-kernel#19 owns it.
"""

import pytest

from oaf_kernel.errors import assert_known_code, load_messages

M09_CODES: tuple[tuple[str, str, str], ...] = (
    (
        "run.not_found",
        "Run not found.",
        "No se encontró la ejecución.",
    ),
    (
        "run.not_cancellable",
        "This run has already ended and cannot be cancelled.",
        "Esta ejecución ya terminó y no se puede cancelar.",
    ),
    (
        "run.definition_not_found",
        "The agent or workflow version to run was not found.",
        "No se encontró la versión del agente o flujo que se quiere ejecutar.",
    ),
    (
        "run.definition_not_published",
        "Only a published version can be run outside a test.",
        "Solo una versión publicada se puede ejecutar fuera de una prueba.",
    ),
    (
        "run.child_not_pinned",
        "This run may only start the agents and workflows its version pins.",
        "Esta ejecución solo puede iniciar los agentes y flujos fijados en su versión.",
    ),
    (
        "run.bundle_check_failed",
        "The installed template failed its signature check, so it cannot run.",
        "La plantilla instalada no pasó la verificación de firma, así que no se puede ejecutar.",
    ),
    (
        "run.trigger_limit_reached",
        "This trigger already has as many runs going as it allows.",
        "Este disparador ya tiene tantas ejecuciones en curso como permite.",
    ),
    (
        "run.not_long_lived",
        "This run does not accept input while it runs.",
        "Esta ejecución no acepta entradas mientras corre.",
    ),
    (
        "run.not_accepting_input",
        "This run has ended and accepts no more input.",
        "Esta ejecución terminó y no acepta más entradas.",
    ),
    (
        "run.ended",
        "This run has ended.",
        "Esta ejecución terminó.",
    ),
    (
        "run.event_type_invalid",
        "The event type is not one a run may report.",
        "El tipo de evento no es uno que una ejecución pueda informar.",
    ),
    (
        "run.event_too_large",
        "The event is too large; store large data as a file.",
        "El evento es demasiado grande; guarda los datos grandes como archivo.",
    ),
    (
        "run.step_not_found",
        "Step not found.",
        "No se encontró el paso.",
    ),
    (
        "run.data_not_kept",
        "This run kept only its summary, so its data is not available.",
        "Esta ejecución guardó solo su resumen, así que sus datos no están disponibles.",
    ),
    (
        "run_operation.not_found",
        "Operation not found.",
        "No se encontró la operación.",
    ),
    (
        "run_operation.stale_fencing",
        "This step was taken over by another worker; stop now.",
        "Otro trabajador tomó este paso; detente ahora.",
    ),
    (
        "run_operation.intent_mismatch",
        "This operation was already recorded with different arguments.",
        "Esta operación ya se registró con otros argumentos.",
    ),
    (
        "run_operation.already_completed",
        "This operation already has a recorded result.",
        "Esta operación ya tiene un resultado registrado.",
    ),
    (
        "pending_action.not_found",
        "Pending action not found.",
        "No se encontró la acción pendiente.",
    ),
    (
        "pending_action.already_answered",
        "This pending action has already been answered.",
        "Esta acción pendiente ya fue respondida.",
    ),
    (
        "pending_action.self_answer",
        "You cannot answer a pending action you created.",
        "No puedes responder una acción pendiente que creaste.",
    ),
    (
        "pending_action.expired",
        "This pending action passed its deadline.",
        "Esta acción pendiente venció su plazo.",
    ),
    (
        "pending_action.form_invalid",
        "The form answer does not match the form.",
        "La respuesta no coincide con el formulario.",
    ),
    (
        "pending_action.not_approved",
        "This action has not been approved for that change.",
        "Esta acción no fue aprobada para ese cambio.",
    ),
    (
        "pending_action.already_used",
        "This approval has already been used.",
        "Esta aprobación ya se usó.",
    ),
    (
        "pending_action.kind_not_allowed",
        "That kind of pending action cannot be created this way.",
        "Ese tipo de acción pendiente no se puede crear así.",
    ),
    (
        "pending_action.run_not_waitable",
        "That run cannot wait for a person now.",
        "Esa ejecución no puede esperar a una persona ahora.",
    ),
    (
        "pending_action.deadline_invalid",
        "The deadline must be in the future and within the run's time limit.",
        "El plazo debe ser futuro y estar dentro del límite de tiempo de la ejecución.",
    ),
    (
        "pending_action.deadline_outcome_not_allowed",
        "An action created by a run cannot be approved by its deadline.",
        "Una acción creada por una ejecución no puede aprobarse al vencer su plazo.",
    ),
    (
        "pending_action.changed_since_approval",
        "This changed since it was approved. Ask for a new confirmation.",
        "Esto cambió después de aprobarse. Pide una nueva confirmación.",
    ),
    (
        "run_settings.retention_out_of_range",
        "Retention must be within the range this installation allows.",
        "La retención debe estar dentro del rango que permite esta instalación.",
    ),
    (
        "run_settings.cap_out_of_range",
        "The run limit must be a positive number within the installation maximum.",
        "El límite de ejecuciones debe ser un número positivo dentro del máximo de la instalación.",
    ),
    # Slices 3 and 4 (S30-8).
    (
        "run.idempotency_conflict",
        "This idempotency key was already used for a different run request.",
        "Esta clave de idempotencia ya se usó para otra solicitud de ejecución.",
    ),
    (
        "thread.busy",
        "This conversation already has a run in progress. Wait for it to finish.",
        "Esta conversación ya tiene una ejecución en curso. Espera a que termine.",
    ),
    (  # OpenAgenticFramework#55
        "pending_action.host_scope_invalid",
        "Once or always applies only when allowing a site.",
        "Una vez o siempre solo se aplica al permitir un sitio.",
    ),
)

_IDS = [code for code, _, _ in M09_CODES]


def test_table_has_the_34_section_5_codes_once_each():
    # Section 5 lists 35 codes with slices 3 and 4's two (S30-8); run.event_cursor_invalid
    # belongs to oaf-kernel#19.
    assert len(_IDS) == 35
    assert len(set(_IDS)) == 35
    assert "run.event_cursor_invalid" not in _IDS


def test_the_slice_codes_carry_their_rows_status():
    from oaf_kernel.contracts.m09_orchestrator import ERROR_CODES

    assert ERROR_CODES["run.idempotency_conflict"] == 409
    assert ERROR_CODES["thread.busy"] == 409
    assert ERROR_CODES["pending_action.host_scope_invalid"] == 422


@pytest.mark.parametrize(("code", "en", "es"), M09_CODES, ids=_IDS)
def test_every_m09_code_has_exact_en_and_es(code: str, en: str, es: str):
    en_messages, es_messages = load_messages("en"), load_messages("es")
    assert code in en_messages, f"{code} is missing from en.json"
    assert code in es_messages, f"{code} is missing from es.json"
    assert en_messages[code] == en, f"{code}: en text differs from the contract"
    assert es_messages[code] == es, f"{code}: es text differs from the contract"


@pytest.mark.parametrize("code", _IDS)
def test_m09_codes_pass_assert_known_code(code: str):
    assert_known_code(code)


@pytest.mark.parametrize(("code", "en", "es"), M09_CODES, ids=_IDS)
def test_m09_es_differs_from_en(code: str, en: str, es: str):
    assert en != es
    assert load_messages("en")[code] != load_messages("es")[code]


def test_the_agent_message_missing_platform_key_has_the_contract_text() -> None:
    """M09 *Step error keys* (amended 2026-11-27, OpenAgenticFramework#534): a platform step's
    key, not a box ``StepError.code``, so the box-code table does not hold it; asserted here."""
    texts = {
        "en": "The agent step got no message: its incoming connection must map one into `task`.",
        "es": "El paso del agente no recibió ningún mensaje: su conexión de entrada debe asignar "
        "uno a `task`.",
    }
    for language, text in texts.items():
        assert load_messages(language)["step.agent_message_missing"] == text


def test_the_agent_input_invalid_platform_key_has_the_contract_text() -> None:
    """M09 *Amendments (2026-11-28, OpenAgenticFramework#645)* point 2."""
    texts = {
        "en": "The agent step got an input that is not an object: map the agent's input fields "
        "into `input`.",
        "es": "El paso del agente recibió una entrada que no es un objeto: asigna los campos de "
        "entrada del agente a `input`.",
    }
    for language, text in texts.items():
        assert load_messages(language)["step.agent_input_invalid"] == text
