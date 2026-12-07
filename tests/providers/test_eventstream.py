# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The replay rig's AWS event-stream framing, checked against botocore's own decoder.

``eventstream.py`` writes the framing botocore expects to *receive*, and botocore ships no encoder
to
check it against. If the framing were wrong, botocore would fail inside the SDK as a connection
error — which this layer maps to ``llm.provider_unavailable``, the same code a real outage gives.
The
Bedrock streaming tests would then pass their retry assertions while proving nothing about
streaming at all. These tests are what make that impossible.
"""

import json

import pytest

from providers import eventstream


def parse(raw: bytes) -> list[tuple[str, dict]]:
    """``raw`` as botocore reads it: the event type and payload of each message."""
    from botocore.eventstream import EventStreamBuffer

    buffer = EventStreamBuffer()
    buffer.add_data(raw)
    return [
        (message.headers[":event-type"], json.loads(message.payload.decode())) for message in buffer
    ]


def test_botocore_reads_back_every_message_this_writes() -> None:
    frames = [
        ("messageStart", {"role": "assistant"}),
        ("contentBlockDelta", {"contentBlockIndex": 0, "delta": {"text": "hi"}}),
        ("contentBlockStop", {"contentBlockIndex": 0}),
        ("messageStop", {"stopReason": "end_turn"}),
        ("metadata", {"usage": {"inputTokens": 11, "outputTokens": 7}, "metrics": {}}),
    ]
    assert parse(eventstream.stream(frames)) == frames


def test_an_empty_stream_is_readable_and_empty() -> None:
    assert parse(eventstream.stream([])) == []


@pytest.mark.parametrize("corruption", ["prelude", "payload", "trailing_crc"])
def test_botocore_refuses_a_corrupted_frame(corruption: str) -> None:
    """The negative control: botocore must notice damage, or it is not checking the framing.

    Without this, a decoder that accepted anything would make the test above pass on bytes that are
    not a valid event stream, and the framing would be unverified.
    """
    from botocore.eventstream import ChecksumMismatch, InvalidHeadersLength, InvalidPayloadLength
    from botocore.exceptions import EventStreamError

    raw = bytearray(eventstream.stream([("messageStop", {"stopReason": "end_turn"})]))
    if corruption == "prelude":
        raw[4] = (raw[4] + 1) % 256  # the headers length, covered by the prelude CRC
    elif corruption == "payload":
        raw[-6] = (raw[-6] + 1) % 256  # inside the payload, covered by the message CRC
    else:
        raw[-1] = (raw[-1] + 1) % 256  # the message CRC itself
    with pytest.raises(
        (ChecksumMismatch, InvalidHeadersLength, InvalidPayloadLength, EventStreamError, ValueError)
    ):
        parse(bytes(raw))


def test_headers_carry_the_content_type_botocore_dispatches_on() -> None:
    from botocore.eventstream import EventStreamBuffer

    buffer = EventStreamBuffer()
    buffer.add_data(eventstream.stream([("metadata", {"usage": {}})]))
    headers = next(iter(buffer)).headers
    assert headers[":message-type"] == "event"
    assert headers[":event-type"] == "metadata"
    assert headers[":content-type"] == "application/json"
