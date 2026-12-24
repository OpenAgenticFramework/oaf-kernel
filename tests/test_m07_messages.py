# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M07 (engines) error codes: contract section 5, typed here by hand.

The table is a literal on purpose. It is never read back from the catalogue or from
``m07_engines.ERROR_CODES``, so a code deleted from ``en.json``, a changed character in
``es.json``, or a status edited in the module fails this test.
"""

import pytest

from oaf_kernel.contracts.m07_engines import ERROR_CODES
from oaf_kernel.errors import assert_known_code, load_messages

M07_CODES: tuple[tuple[str, int, str, str], ...] = (
    (
        "engine.not_found",
        400,
        "Unknown engine or engine version.",
        "Motor o versión de motor desconocidos.",
    ),
    (
        "engine.setting_unsupported",
        400,
        "This engine does not support that setting.",
        "Este motor no admite ese ajuste.",
    ),
    (
        "engine.provider_unsupported",
        400,
        "This engine cannot use that provider.",
        "Este motor no puede usar ese proveedor.",
    ),
    (
        "engine.cannot_resume",
        409,
        "This engine cannot resume a paused run.",
        "Este motor no puede reanudar una ejecución en pausa.",
    ),
    (
        "engine.gave_up",
        422,
        "The agent stopped without finishing the task.",
        "El agente se detuvo sin terminar la tarea.",
    ),
    (  # amended 2026-12-23, oaf-engines#72
        "engine.page_not_read",
        422,
        "The agent did not read the page it was given. "
        "In its instructions, tell it to read the address.",
        "El agente no leyó la página que recibió. En sus instrucciones, dile que lea la dirección.",
    ),
    (
        "engine.limit_max_steps",
        422,
        "The run stopped: it reached its maximum number of steps.",
        "La ejecución se detuvo: alcanzó su número máximo de pasos.",
    ),
    (
        "engine.limit_max_spend",
        422,
        "The run stopped: it reached its maximum spend.",
        "La ejecución se detuvo: alcanzó su gasto máximo.",
    ),
    (
        "engine.llm_error",
        502,
        "The AI model returned an error.",
        "El modelo de IA devolvió un error.",
    ),
    (
        "engine.output_invalid",
        422,
        "The agent's answer did not match its output schema.",
        "La respuesta del agente no coincidió con su esquema de salida.",
    ),
    (
        "engine.cli_exited",
        502,
        "The coding agent stopped unexpectedly.",
        "El agente de programación se detuvo inesperadamente.",
    ),
    (
        "engine.child_failed",
        422,
        "An agent this agent called failed.",
        "Falló un agente al que llamó este agente.",
    ),
    (  # slice 2, S10-7
        "git.checkout_failed",
        502,
        "The repository could not be checked out for the run.",
        "No se pudo obtener el repositorio para la ejecución.",
    ),
    (  # phase 6 amendment, G6 and C90
        "git.rebase_conflict",
        409,
        "The branch could not be rebased onto its base: the changes conflict.",
        "No se pudo rebasar la rama sobre su base: los cambios están en conflicto.",
    ),
)

_IDS = [code for code, _, _, _ in M07_CODES]


def test_the_table_has_the_fourteen_section_5_codes_once_each():
    assert len(_IDS) == 14
    assert len(set(_IDS)) == 14


@pytest.mark.parametrize(("code", "status", "en", "es"), M07_CODES, ids=_IDS)
def test_every_m07_code_has_exact_en_and_es(code: str, status: int, en: str, es: str):
    en_messages, es_messages = load_messages("en"), load_messages("es")
    assert code in en_messages, f"{code} is missing from en.json"
    assert code in es_messages, f"{code} is missing from es.json"
    assert en_messages[code] == en, f"{code}: en text differs from the contract"
    assert es_messages[code] == es, f"{code}: es text differs from the contract"
    assert_known_code(code)


@pytest.mark.parametrize(("code", "status", "en", "es"), M07_CODES, ids=_IDS)
def test_every_m07_code_carries_its_rows_status(code: str, status: int, en: str, es: str):
    assert ERROR_CODES[code] == status, f"{code}: status differs from the contract"


def test_the_module_table_names_exactly_these_codes():
    assert sorted(ERROR_CODES) == sorted(_IDS)


@pytest.mark.parametrize(("code", "status", "en", "es"), M07_CODES, ids=_IDS)
def test_m07_es_differs_from_en(code: str, status: int, en: str, es: str):
    assert en != es
    assert load_messages("en")[code] != load_messages("es")[code]
