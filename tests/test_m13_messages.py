# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13's platform-health warning keys (contract section 5) in the kernel catalogue, en and es.

``HealthReport.warnings`` carries message keys and the UI translates each one, so a key the API
emits with no catalogue text is shown to the operator as a raw key. oaf-api emits all four
(oaf-api#36); ``health.tenant_purge_stalled`` and ``health.egress_installation_wide`` had no text
until oaf-kernel#152.
"""

from oaf_kernel.errors import load_messages
from oaf_kernel.fakes.m13_observability import WARNING_KEYS

# Typed from the contract's warning-key table, not read back from the catalogue or the fake.
CONTRACT_TEXT: dict[str, tuple[str, str]] = {
    "health.master_key_backup_unconfirmed": (
        "The master key backup has not been confirmed yet. Save the backup and confirm it.",
        "La copia de seguridad de la clave maestra aún no se ha confirmado. "
        "Guarda la copia y confírmala.",
    ),
    "health.signup_key_pending": (
        "Some new workspaces are still waiting for their encryption key after 5 minutes. "
        "Check that the vault is unlocked.",
        "Algunos espacios de trabajo nuevos siguen esperando su clave de cifrado después de "
        "5 minutos. Comprueba que la bóveda esté desbloqueada.",
    ),
    "health.tenant_purge_stalled": (
        "A deleted workspace's files are overdue for removal. "
        "Check the files service and its storage.",
        "La eliminación de los archivos de un espacio de trabajo borrado está atrasada. "
        "Revisa el servicio de archivos y su almacenamiento.",
    ),
    "health.egress_installation_wide": (
        "Some egress allowlist entries are reachable from every workspace.",
        "Algunas entradas de la lista permitida de salida son accesibles desde todos los "
        "espacios de trabajo.",
    ),
}


def test_the_fake_s_warning_keys_are_the_contract_table() -> None:
    assert set(WARNING_KEYS) == set(CONTRACT_TEXT)


def test_every_warning_key_has_the_contract_s_en_and_es_text() -> None:
    en, es = load_messages("en"), load_messages("es")
    for key, (en_text, es_text) in CONTRACT_TEXT.items():
        assert en.get(key) == en_text, key
        assert es.get(key) == es_text, key


def test_the_catalogue_holds_no_health_key_outside_the_table() -> None:
    for language in ("en", "es"):
        keys = {k for k in load_messages(language) if k.startswith("health.")}
        assert keys == set(CONTRACT_TEXT), language
