# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runner check problems (M10; phase 2 Gaps G21; oaf-runner#14): eleven codes, en and es text."""

from typing import get_args

from oaf_kernel.errors import load_messages
from oaf_kernel.runner_problems import (
    RUNNER_PROBLEM_CODES,
    RunnerProblemCode,
    runner_problem_key,
)

# Typed by hand from the G21 ruling, never read back from the catalogue.
TEXTS: dict[str, tuple[str, str]] = {
    "docker_unreachable": (
        "Docker socket not reachable.",
        "No se puede acceder al socket de Docker.",
    ),
    "isolated_network_unavailable": (
        "This host cannot create isolated box networks; add the firewall rule from the install"
        " guide.",
        "Este equipo no puede crear redes aisladas para los contenedores; agrega la regla de"
        " cortafuegos de la guía de instalación.",
    ),
    "box_image_missing": (
        "The test box image is missing.",
        "Falta la imagen del contenedor de prueba.",
    ),
    "box_start_failed": (
        "The test box could not start.",
        "No se pudo iniciar el contenedor de prueba.",
    ),
    "box_reached_database": (
        "A test box reached the platform database.",
        "Un contenedor de prueba alcanzó la base de datos de la plataforma.",
    ),
    "box_reached_internal_listener": (
        "A test box reached an internal platform service.",
        "Un contenedor de prueba alcanzó un servicio interno de la plataforma.",
    ),
    "box_reached_host": (
        "A test box reached this host.",
        "Un contenedor de prueba alcanzó este equipo.",
    ),
    "box_reached_other_box": (
        "A test box reached another box.",
        "Un contenedor de prueba alcanzó otro contenedor.",
    ),
    "broker_unreachable": (
        "A test box could not reach the credential broker.",
        "Un contenedor de prueba no pudo contactar al intermediario de credenciales.",
    ),
    "box_privileged": (
        "A test box ran with more privileges than allowed.",
        "Un contenedor de prueba se ejecutó con más privilegios de los permitidos.",
    ),
    "isolation_not_checked": (
        "The runner could not check whether test boxes are isolated from a platform address. Set"
        " OAF_RUNNER_CHECK_HOST_PORTS to a port that listens on this host, or check the platform"
        " addresses in the runner's settings.",
        "El runner no pudo comprobar si los contenedores de prueba están aislados de una dirección"
        " de la plataforma. Indica en OAF_RUNNER_CHECK_HOST_PORTS un puerto que escuche en este"
        " equipo, o revisa las direcciones de la plataforma en la configuración del runner.",
    ),
}


def test_runner_problem_codes_are_the_eleven_of_the_ruling():
    assert RUNNER_PROBLEM_CODES == get_args(RunnerProblemCode)
    assert len(RUNNER_PROBLEM_CODES) == 11
    assert set(RUNNER_PROBLEM_CODES) == set(TEXTS)


def test_every_runner_problem_code_has_en_and_es():
    en, es = load_messages("en"), load_messages("es")
    for code in RUNNER_PROBLEM_CODES:
        key = runner_problem_key(code)
        assert key == f"runner.problem.{code}"
        assert (en[key], es[key]) == TEXTS[code], code


def test_no_other_runner_problem_key_in_the_catalogues():
    for language in ("en", "es"):
        keys = {k for k in load_messages(language) if k.startswith("runner.problem.")}
        assert keys == {f"runner.problem.{c}" for c in TEXTS}, language
