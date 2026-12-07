# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A refusal the broker made is raised under the broker's code, not read as the provider's.

OpenAgenticFramework#76: an assistant build died twice at exactly its 201st model call with
"provider.key_rejected ... provider_status=403". It was the broker refusing the run's 201st step
(403 ``broker.max_steps_reached``), and reading the status alone turned that into a rejected key.
"""

import json

import pytest
from pydantic import SecretStr

from oaf_kernel.contracts.m10_runner import ERROR_CODES
from oaf_kernel.errors import ApiError
from oaf_kernel.providers._adapter import broker_refusal, failure_for_status
from oaf_kernel.providers.registry import adapter_for
from providers.conftest import minimal_request
from providers.replay import Refusal, ReplayServer

#: The protocols whose SDK hands the error body over; bedrock's does not carry a kernel body.
WITH_BODY = ["openai_chat", "anthropic_messages", "gemini"]


def _body(code: str) -> bytes:
    return json.dumps(
        {"error": {"code": code, "message": "refused", "request_id": "req_1"}}
    ).encode()


@pytest.mark.parametrize(
    "code", ["broker.max_steps_reached", "broker.max_spend_reached", "broker.model_not_pinned"]
)
def test_a_broker_body_names_the_broker_code(code: str) -> None:
    error = failure_for_status(403, json.loads(_body(code)))
    assert error.code == code
    assert error.status == ERROR_CODES[code]
    assert error.details == {"provider_status": 403}


def test_the_openai_shape_with_only_the_error_object_is_read_too() -> None:
    assert broker_refusal({"code": "broker.max_steps_reached", "message": "x"}) == (
        "broker.max_steps_reached"
    )


@pytest.mark.parametrize(
    "body",
    [
        None,
        "text",
        {"error": {"code": "invalid_api_key"}},
        {"error": {"code": "broker.made_up"}},
        {"error": {"code": 403}},
        {"error": "broker.max_steps_reached"},
    ],
)
def test_anything_else_keeps_the_status_mapping(body: object) -> None:
    assert broker_refusal(body) is None
    assert failure_for_status(403, body).code == "provider.key_rejected"


@pytest.mark.parametrize("protocol", WITH_BODY)
async def test_every_adapter_raises_the_brokers_code_for_the_brokers_refusal(
    protocol: str, replay_factory: list[ReplayServer]
) -> None:
    server = ReplayServer(protocol, [Refusal(403, body=_body("broker.max_steps_reached"))])
    replay_factory.append(server)
    adapter = adapter_for(protocol, f"{server.url}/c/con_test", SecretStr("sk_not_a_real_key"))
    with pytest.raises(ApiError) as raised:
        await adapter.chat(minimal_request())
    assert raised.value.code == "broker.max_steps_reached"
    assert raised.value.__cause__ is None


@pytest.mark.parametrize("protocol", WITH_BODY)
async def test_a_providers_own_403_is_still_a_rejected_key(
    protocol: str, replay_factory: list[ReplayServer]
) -> None:
    server = ReplayServer(protocol, [403])
    replay_factory.append(server)
    adapter = adapter_for(protocol, f"{server.url}/c/con_test", SecretStr("sk_not_a_real_key"))
    with pytest.raises(ApiError) as raised:
        await adapter.chat(minimal_request())
    assert raised.value.code == "provider.key_rejected"
