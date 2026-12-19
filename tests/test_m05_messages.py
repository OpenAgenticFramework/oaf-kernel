# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M05 (tools and connections) error codes: every row of contract section 5, typed here.

The table is a literal on purpose, as ``test_m07_messages.py``'s is: it is never read back from
the catalogue or from ``m05_tools.ERROR_CODES``, so a code deleted from ``en.json``, a changed
character in ``es.json``, or a status edited in the module fails this test. Slice 2 brought 17 of
the rows (S10-7, S30-8); phase 3 (P3-0b) brings the rest, with phase 6's three (G1), so the
module's table and section 5 are now the same 54 codes.
"""

import pytest

from oaf_kernel.contracts.m05_tools import ERROR_CODES
from oaf_kernel.errors import assert_known_code, load_messages

M05_CODES: tuple[tuple[str, int, str, str], ...] = (
    (
        "tool.not_found",
        404,
        "Tool not found.",
        "No se encontró la herramienta.",
    ),
    (
        "tool.version_not_found",
        404,
        "That version of the tool does not exist.",
        "Esa versión de la herramienta no existe.",
    ),
    (
        "tool.no_reconcile",
        409,
        "This tool has no reconcile check, so it cannot be retried automatically.",
        "Esta herramienta no tiene verificación de conciliación, así que no se puede reintentar automáticamente.",  # noqa: E501
    ),
    (
        "tool.input_invalid",
        400,
        "The tool input does not match its schema.",
        "La entrada de la herramienta no coincide con su esquema.",
    ),
    (
        "tool.output_invalid",
        502,
        "The tool returned output that does not match its schema.",
        "La herramienta devolvió una salida que no coincide con su esquema.",
    ),
    (
        "tool.outcome_unknown",
        502,
        "The outcome of this call is unknown: it may already have been saved. It will not be sent again until the platform has checked.",  # noqa: E501
        "No se conoce el resultado de esta llamada: puede que ya se haya guardado. No se enviará de nuevo hasta que la plataforma lo haya comprobado.",  # noqa: E501
    ),
    (
        "tool.manifest_mismatch",
        500,
        "The extension's code does not match its signed manifest.",
        "El código de la extensión no coincide con su manifiesto firmado.",
    ),
    (
        "tool.abi_mismatch",
        500,
        "The extension was built for a different box image.",
        "La extensión se compiló para otra imagen de caja.",
    ),
    (
        "tool.path_outside_workspace",
        400,
        "That path is outside the run's workspace.",
        "Esa ruta está fuera del espacio de trabajo de la ejecución.",
    ),
    (
        "tool.file_too_large",
        413,
        "That file is too large to read.",
        "Ese archivo es demasiado grande para leerlo.",
    ),
    (
        "tool.address_literal",
        400,
        "Use a host name, not an IP address: the platform reaches named hosts only.",
        "Usa un nombre de host, no una dirección IP: la plataforma solo llega a hosts con nombre.",
    ),
    (
        "tool.host_not_allowed",
        403,
        "This agent may not reach that host. Add it to the agent's allowed hosts.",
        "Este agente no puede llegar a ese host. Agrégalo a los hosts permitidos del agente.",
    ),
    (
        "tool.redirect_refused",
        502,
        "The site redirected to an address this agent may not reach.",
        "El sitio redirigió a una dirección a la que este agente no puede llegar.",
    ),
    (  # OpenAgenticFramework#55: web access
        "tool.host_denied",
        403,
        "The person did not allow this agent to open that site.",
        "La persona no permitió que este agente abriera ese sitio.",
    ),
    (
        "tool.page_not_found",
        502,
        "The page was not found (HTTP {status}).",
        "No se encontró la página (HTTP {status}).",
    ),
    (
        "tool.page_refused",
        502,
        "The site refused the request (HTTP {status}).",
        "El sitio rechazó la solicitud (HTTP {status}).",
    ),
    (
        "git.push_failed",
        502,
        "The branch could not be pushed to the repository.",
        "No se pudo enviar la rama al repositorio.",
    ),
    (
        "git.nothing_to_commit",
        409,
        "There are no changes to open a pull request with.",
        "No hay cambios con los que abrir una solicitud de cambios.",
    ),
    (
        "git.repository_not_permitted",
        403,
        "This run is not allowed to work on that repository.",
        "Esta ejecución no tiene permiso para trabajar en ese repositorio.",
    ),
    (
        "github.forbidden",
        403,
        "GitHub refused the request: check the token's permissions on the repository.",
        "GitHub rechazó la solicitud: revisa los permisos del token sobre el repositorio.",
    ),
    (
        "github.not_found",
        404,
        "GitHub could not find the repository or branch.",
        "GitHub no encontró el repositorio o la rama.",
    ),
    (
        "github.validation_failed",
        422,
        "GitHub did not accept the pull request.",
        "GitHub no aceptó la solicitud de cambios.",
    ),
    (
        "github.rate_limited",
        429,
        "GitHub is rate limiting this installation; try again later.",
        "GitHub está limitando la frecuencia de esta instalación; inténtalo más tarde.",
    ),
    (
        "github.review_failed",
        409,
        "The review could not be posted or matched safely on the pull request.",
        "No se pudo publicar o identificar con seguridad la revisión en la solicitud de cambios.",
    ),
    (
        "package.not_found",
        404,
        "Extension package not found.",
        "No se encontró el paquete de extensión.",
    ),
    (
        "package.signature_invalid",
        400,
        "The package signature is not valid.",
        "La firma del paquete no es válida.",
    ),
    (
        "package.untrusted_publisher",
        403,
        "The package publisher is not trusted on this installation.",
        "El editor del paquete no es de confianza en esta instalación.",
    ),
    (
        "package.digest_mismatch",
        400,
        "The package contents do not match its identity.",
        "El contenido del paquete no coincide con su identidad.",
    ),
    (
        "package.manifest_invalid",
        400,
        "The package manifest is not valid.",
        "El manifiesto del paquete no es válido.",
    ),
    (
        "package.entry_refused",
        400,
        "The package contains a file that is not allowed (link, device or unsafe path).",
        "El paquete contiene un archivo no permitido (enlace, dispositivo o ruta insegura).",
    ),
    (
        "package.version_conflict",
        409,
        "This package version already exists with different contents.",
        "Esta versión del paquete ya existe con otro contenido.",
    ),
    (
        "package.platform_too_old",
        409,
        "This package needs a newer platform version.",
        "Este paquete necesita una versión más nueva de la plataforma.",
    ),
    (
        "mcp_server.not_found",
        404,
        "MCP server not found.",
        "No se encontró el servidor MCP.",
    ),
    (
        "mcp_server.unreachable",
        502,
        "The MCP server could not be reached.",
        "No se pudo contactar al servidor MCP.",
    ),
    (
        "mcp_server.url_invalid",
        400,
        "The MCP server address is not valid; use an https URL.",
        "La dirección del servidor MCP no es válida; usa una URL https.",
    ),
    (
        "mcp_server.invalid_tools",
        502,
        "The MCP server returned tools that cannot be imported.",
        "El servidor MCP devolvió herramientas que no se pueden importar.",
    ),
    (
        "openapi_import.not_found",
        404,
        "OpenAPI import not found.",
        "No se encontró la importación OpenAPI.",
    ),
    (
        "openapi_import.invalid_document",
        400,
        "The OpenAPI document is not valid.",
        "El documento OpenAPI no es válido.",
    ),
    (
        "openapi_import.unknown_operation",
        400,
        "That operation is not in the OpenAPI document.",
        "Esa operación no está en el documento OpenAPI.",
    ),
    (
        "openapi_import.document_changed",
        409,
        "The API description changed since it was previewed. Preview it again.",
        "La descripción de la API cambió desde la vista previa. Vuelve a previsualizarla.",
    ),
    (
        "api_catalogue.not_found",
        404,
        "That API is not in the catalogue.",
        "Esa API no está en el catálogo.",
    ),
    (
        "api_catalogue.entry_disabled",
        409,
        "An admin has turned this API off for the workspace.",
        "Un administrador desactivó esta API para el espacio de trabajo.",
    ),
    (
        "api_catalogue.connection_required",
        400,
        "These operations read private data, so they need a connection.",
        "Estas operaciones leen datos privados, así que necesitan una conexión.",
    ),
    (
        "connection.not_found",
        404,
        "Connection not found.",
        "No se encontró la conexión.",
    ),
    (
        "connection.kind_not_found",
        400,
        "Unknown connection kind.",
        "Tipo de conexión desconocido.",
    ),
    (
        "connection.repository_invalid",
        400,
        "The repository must be one owner/name, such as acme/website.",
        "El repositorio debe ser un único propietario/nombre, por ejemplo acme/website.",
    ),
    (
        "connection.repository_not_listed",
        400,
        "That repository is not one of this connection's repositories.",
        "Ese repositorio no es uno de los repositorios de esta conexión.",
    ),
    (
        "connection.secret_required",
        400,
        "This connection needs a key or password.",
        "Esta conexión necesita una clave o contraseña.",
    ),
    (
        "connection.not_oauth",
        400,
        "This connection does not use OAuth.",
        "Esta conexión no usa OAuth.",
    ),
    (
        "connection.oauth_state_invalid",
        400,
        "This sign-in link is invalid or has expired.",
        "Este enlace de inicio de sesión no es válido o ha caducado.",
    ),
    (
        "connection.oauth_denied",
        400,
        "Access was not granted by the service.",
        "El servicio no concedió el acceso.",
    ),
    (
        "connection.host_not_allowed",
        403,
        "This connection's key cannot be sent to that address. Ask the connection's owner or an admin to allow it.",  # noqa: E501
        "La clave de esta conexión no se puede enviar a esa dirección. Pide al dueño de la conexión o a un administrador que la permita.",  # noqa: E501
    ),
    (
        "connection.hosts_admin_only",
        403,
        "Only the connection's creator or a workspace admin can change where its key may be sent.",
        "Solo quien creó la conexión o un administrador del espacio de trabajo puede cambiar adónde se puede enviar su clave.",  # noqa: E501
    ),
    (
        "connection.imports_not_allowed",
        403,
        "This connection's key may only be used by its own tools. Ask the connection's owner or an admin to allow imported API operations.",  # noqa: E501
        "La clave de esta conexión solo la pueden usar sus propias herramientas. Pide al dueño de la conexión o a un administrador que permita operaciones de API importadas.",  # noqa: E501
    ),
    (
        "connection.test_failed",
        422,
        "The connection test failed.",
        "La prueba de la conexión falló.",
    ),
    (
        "connection.use_forbidden",
        403,
        "You are not allowed to use this connection.",
        "No tienes permiso para usar esta conexión.",
    ),
    # OpenAgenticFramework#671.
    (
        "connection.not_assigned",
        403,
        "This secret is not assigned to this agent or workflow. Ask the secret's owner or "
        "an admin to assign it.",
        "Este secreto no está asignado a este agente o flujo de trabajo. Pide al dueño del "
        "secreto o a un administrador que lo asigne.",
    ),
    (
        "connection.assign_forbidden",
        403,
        "Only the secret's creator or a workspace admin, who may also edit that agent or "
        "workflow, can choose who may use it.",
        "Solo quien creó el secreto o un administrador del espacio de trabajo, que además "
        "pueda editar ese agente o flujo de trabajo, puede elegir quién lo usa.",
    ),
    (
        "connection.not_restricted",
        409,
        "Any agent or workflow may use this connection, so it takes no assignments.",
        "Cualquier agente o flujo de trabajo puede usar esta conexión, así que no admite "
        "asignaciones.",
    ),
    (
        "connection.assign_target_not_found",
        404,
        "That agent or workflow was not found.",
        "No se encontró ese agente o flujo de trabajo.",
    ),
    (
        "connection.enters_box_admin_only",
        403,
        "Only a workspace admin can let a connection enter the box.",
        "Solo un administrador del espacio de trabajo puede permitir que una conexión entre en la caja.",  # noqa: E501
    ),
    (
        "connection.kind_cannot_enter_box",
        400,
        "This kind of connection is never given to the box.",
        "Este tipo de conexión nunca se entrega a la caja.",
    ),
    (
        "connection.enters_box_on_remote_runner",
        409,
        "A connection that enters the box cannot be used on a remote runner.",
        "Una conexión que entra en la caja no se puede usar en un ejecutor remoto.",
    ),
    (
        "connection.cannot_mint",
        409,
        "This connection cannot issue a short-lived token.",
        "Esta conexión no puede emitir un token de corta duración.",
    ),
    (
        "connection.needs_attention",
        409,
        "This connection needs attention: reconnect it or replace its key.",
        "Esta conexión necesita atención: vuelve a conectarla o reemplaza su clave.",
    ),
    (
        "oauth_app.not_found",
        404,
        "OAuth app not found.",
        "No se encontró la aplicación OAuth.",
    ),
    (
        "oauth_app.provider_unknown",
        400,
        "Unknown OAuth provider.",
        "Proveedor OAuth desconocido.",
    ),
    (
        "trust.root_not_found",
        404,
        "That trusted root is not pinned on this installation.",
        "Esa raíz de confianza no está fijada en esta instalación.",
    ),
    (
        "trust.root_already_pinned",
        409,
        "That root is already pinned.",
        "Esa raíz ya está fijada.",
    ),
    (
        "trust.publisher_not_found",
        404,
        "That publisher is not approved on this installation.",
        "Ese editor no está aprobado en esta instalación.",
    ),
    # oaf-kernel#31: nothing recorded yet is a state, not an outage.
    (
        "release.no_current_generation",
        404,
        "This install has no recorded release yet."
        " The server operator must finish the install or upgrade.",
        "Esta instalación aún no tiene una versión registrada."
        " El operador del servidor debe terminar la instalación o la actualización.",
    ),
)

_IDS = [code for code, _, _, _ in M05_CODES]

#: S10-7's eight M05 codes: each must be in the table above.
S10_7_M05 = {
    "connection.repository_invalid",
    "tool.path_outside_workspace",
    "tool.file_too_large",
    "git.push_failed",
    "git.nothing_to_commit",
    "github.forbidden",
    "github.not_found",
    "github.validation_failed",
}
#: The package verifier's refusals (P3-0b): the trust boundary's codes.
VERIFIER = {
    "package.signature_invalid",
    "package.untrusted_publisher",
    "package.digest_mismatch",
    "package.manifest_invalid",
    "package.entry_refused",
}


def test_the_table_has_every_section_5_code_once():
    assert len(_IDS) == len(set(_IDS)) == 71
    assert S10_7_M05 <= set(_IDS)
    assert VERIFIER <= set(_IDS)
    assert "github.review_failed" in _IDS  # S30-8


@pytest.mark.parametrize(("code", "status", "en", "es"), M05_CODES, ids=_IDS)
def test_every_m05_code_has_exact_en_and_es(code: str, status: int, en: str, es: str):
    en_messages, es_messages = load_messages("en"), load_messages("es")
    assert en_messages.get(code) == en, f"{code}: en text differs from the contract"
    assert es_messages.get(code) == es, f"{code}: es text differs from the contract"
    assert en != es
    assert_known_code(code)


@pytest.mark.parametrize(("code", "status", "en", "es"), M05_CODES, ids=_IDS)
def test_every_m05_code_carries_its_rows_status(code: str, status: int, en: str, es: str):
    assert ERROR_CODES[code] == status, f"{code}: status differs from the contract"


def test_the_module_table_names_exactly_these_codes():
    assert sorted(ERROR_CODES) == sorted(_IDS)
