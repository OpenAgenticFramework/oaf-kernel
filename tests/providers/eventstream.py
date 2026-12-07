# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The AWS event-stream framing Bedrock streams arrive in, for the replay server.

``botocore`` ships a *decoder* for ``application/vnd.amazon.eventstream`` and no encoder, so the
replay server has to produce the framing itself. It is written here rather than inline because it
has to be checked against botocore's own decoder: ``test_eventstream.py`` round-trips every message
this builds through ``botocore.eventstream.EventStreamBuffer``.

**Why that check matters.** A hand-rolled framing that botocore cannot parse fails inside the SDK as
a connection error, which this layer maps to ``llm.provider_unavailable`` — the same code a genuine
provider outage produces. The Bedrock streaming tests would then pass their retry assertions while
proving nothing about streaming. The round-trip test is what stops a broken fixture reading as a
healthy provider.

Format (one message): total length, headers length, prelude CRC32, headers, payload, message CRC32;
every integer big-endian, CRCs over everything before them.
"""

import binascii
import json
import struct
from typing import Any

_HEADER_STRING = 7  # the one header value type these messages use


def _header(name: str, value: str) -> bytes:
    key = name.encode()
    val = value.encode()
    return (
        struct.pack("!B", len(key))
        + key
        + struct.pack("!B", _HEADER_STRING)
        + struct.pack("!H", len(val))
        + val
    )


def message(payload: bytes, headers: dict[str, str]) -> bytes:
    """One framed event-stream message."""
    head = b"".join(_header(k, v) for k, v in headers.items())
    total = 16 + len(head) + len(payload)
    prelude = struct.pack("!II", total, len(head))
    prelude += struct.pack("!I", binascii.crc32(prelude) & 0xFFFFFFFF)
    body = prelude + head + payload
    return body + struct.pack("!I", binascii.crc32(body) & 0xFFFFFFFF)


def event(name: str, payload: dict[str, Any]) -> bytes:
    """One Converse stream event, framed as botocore expects to receive it."""
    return message(
        json.dumps(payload).encode(),
        {
            ":message-type": "event",
            ":event-type": name,
            ":content-type": "application/json",
        },
    )


def stream(events: list[tuple[str, dict[str, Any]]]) -> bytes:
    """A whole response body: the events in order."""
    return b"".join(event(name, payload) for name, payload in events)
