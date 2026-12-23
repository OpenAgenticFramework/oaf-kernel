# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The declaration of an internal contract: one ``Protocol``, read by server and client alike.

``@contract(module=..., major=...)`` marks a ``Protocol`` class; ``@operation(...)`` marks each of
its methods. A method takes one request model and returns one response model; both come from its
annotations. ``declared_operations`` is the only reader: the server mounts exactly what it
returns and the client sends exactly what it returns, so path, method and models cannot drift
(ADR 0020 point 2).
"""

import inspect
import typing
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, SecretBytes

from oaf_kernel.context import CredentialKind
from oaf_kernel.errors import assert_known_code

_OP_ATTR = "__oaf_operation__"
_CONTRACT_ATTR = "__oaf_contract__"
HTTP_METHOD = "POST"
# The body cap of an operation that declares none (ADR 0020 amendment 8).
DEFAULT_MAX_BODY_BYTES = 1024 * 1024


@dataclass(frozen=True)
class OperationSpec:
    """What ``@operation`` declares."""

    callers: frozenset[str]
    kinds: frozenset[CredentialKind] | None  # None: a no-tenant operation (ADR 0020 point 4)
    mutating: bool
    errors: tuple[str, ...]
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES  # bytes of request body read before 413
    # The operation returns a secret (ADR 0020 amendment 7): never deduplicated, its ``SecretStr``
    # values sent unmasked, its request and response never logged.
    returns_secret: bool = False
    # A mutating operation the server does not deduplicate: its key is still required and sent,
    # but no idempotency row is written. For a naturally idempotent teardown whose own effect
    # removes what the row's tenant wall reads (``M01.revoke_run_credential``), or whose callee
    # keeps no idempotency tables (``M10.stop_box``).
    deduplicated: bool = True


@dataclass(frozen=True)
class Operation:
    name: str
    spec: OperationSpec
    request_model: type[BaseModel]
    response_model: type[BaseModel]
    method: str = HTTP_METHOD


@dataclass(frozen=True)
class ContractId:
    module: str
    major: int


def operation[F: Callable[..., Any]](
    *,
    callers: frozenset[str],
    kinds: frozenset[CredentialKind] | None,
    mutating: bool,
    errors: tuple[str, ...],
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    returns_secret: bool = False,
    deduplicated: bool = True,
) -> Callable[[F], F]:
    """Declare one operation of a contract ``Protocol``.

    ``max_body_bytes`` caps the request body the server reads; past it the call is 413
    ``request.too_large`` (ADR 0020 amendment 8).

    ``mutating=True``: the HTTP client sends the caller's bound ``Idempotency-Key`` and the HTTP
    server deduplicates on it (``oaf_kernel.internal.idempotency``). An in-process call (the
    implementation called directly) and a fake do not deduplicate: called twice, they run twice.

    ``returns_secret=True`` (ADR 0020 amendment 7; today ``M01.issue_broker_token`` and
    ``M03.use_secret``): the operation is never deduplicated (its response is never stored; a retry
    mints or reads again), the adapter sends its ``SecretStr`` values unmasked in both directions
    (every other operation keeps them masked), and neither its request nor its response is ever
    logged. A wire model cannot hold ``SecretBytes``, on this or any operation: bytes cross
    internal operations as base64 text (see ``declared_operations``).

    ``deduplicated=False`` (mutating operations only): the client still sends the bound key and the
    server still requires one, but the server writes no idempotency row, so a repeat runs again.
    Only for an operation that is idempotent by its own effect.
    """
    if not callers:
        raise ValueError("an operation needs at least one caller; an empty set admits nobody")
    if kinds is not None and not kinds:
        raise ValueError("kinds is None for a no-tenant operation, never an empty set")
    for code in errors:
        assert_known_code(code)  # UnknownErrorCode is a ValueError
    if type(returns_secret) is not bool:
        raise ValueError("returns_secret is True or False")
    if type(deduplicated) is not bool:
        raise ValueError("deduplicated is True or False")
    if not deduplicated and not mutating:
        raise ValueError(
            "deduplicated=False is for a mutating operation; a read is never deduplicated"
        )
    if type(max_body_bytes) is not int or max_body_bytes < 1:
        raise ValueError("max_body_bytes is a positive whole number of bytes")

    spec = OperationSpec(
        callers=callers,
        kinds=kinds,
        mutating=mutating,
        errors=errors,
        max_body_bytes=max_body_bytes,
        returns_secret=returns_secret,
        deduplicated=deduplicated,
    )

    def mark(fn: F) -> F:
        setattr(fn, _OP_ATTR, spec)
        return fn

    return mark


def contract[P: type](*, module: str, major: int) -> Callable[[P], P]:
    """Declare the module and major version of a contract ``Protocol``; they form its paths."""
    if major < 1:
        raise ValueError("a contract major version starts at 1")

    def mark(protocol: P) -> P:
        setattr(protocol, _CONTRACT_ATTR, ContractId(module, major))
        return protocol

    return mark


def contract_id(protocol: type) -> ContractId:
    found: ContractId | None = protocol.__dict__.get(_CONTRACT_ATTR)
    if found is None:
        raise TypeError(f"{protocol.__name__} is not declared with @contract(module=, major=)")
    return found


def operation_path(module: str, major: int, name: str) -> str:
    return f"/internal/{module}/v{major}/{name}"


def _members(protocol: type) -> dict[str, Any]:
    """Every member by name over the MRO, the most derived definition winning.

    A member that redefines an inherited operation without being declared with ``@operation``
    itself is a ``TypeError``, whatever it is (a method, ``None``, a plain value): the inherited
    operation would otherwise stay in the contract behind a definition that says it is not one.
    """
    declared: dict[str, Any] = {}
    for klass in reversed(protocol.__mro__):
        if klass in (object, typing.Protocol, typing.Generic):
            continue
        for name, member in klass.__dict__.items():
            previous = declared.get(name)
            if (
                previous is not None
                and getattr(previous, _OP_ATTR, None) is not None
                and getattr(member, _OP_ATTR, None) is None
            ):
                raise TypeError(
                    f"{protocol.__name__}.{name} overrides an operation without @operation"
                )
            declared[name] = member
    return declared


def declared_operations(protocol: type) -> list[Operation]:
    """Every ``@operation`` of ``protocol`` and the protocols it extends, models resolved.

    Inherited operations come first (base to derived); an override replaces the inherited one.
    A request or response model holding ``SecretBytes`` is refused with a ``ValueError`` naming
    the field: the adapter reveals a secret to its raw bytes before serialising, so a non-UTF-8
    value cannot cross the wire (oaf-kernel#63). Bytes travel as base64 text instead: a
    ``Base64Bytes`` field, or a ``SecretStr`` holding base64 on a ``returns_secret`` operation.
    """
    ops: list[Operation] = []
    for name, member in _members(protocol).items():
        spec: OperationSpec | None = getattr(member, _OP_ATTR, None)
        if spec is None:
            continue
        hints = typing.get_type_hints(member)
        params = [p for p in inspect.signature(member).parameters if p != "self"]
        if len(params) != 1:
            raise TypeError(f"{protocol.__name__}.{name} must take exactly one request model")
        request, response = hints.get(params[0]), hints.get("return")
        for model in (request, response):
            if not (isinstance(model, type) and issubclass(model, BaseModel)):
                raise TypeError(f"{protocol.__name__}.{name}: request and response are models")
            for field, info in model.model_fields.items():
                if _holds_secret_bytes(info.annotation):
                    raise ValueError(
                        f"{protocol.__name__}.{name}: {model.__name__}.{field} holds SecretBytes; "
                        "bytes cross internal operations as base64 text (use Base64Bytes, or a "
                        "SecretStr holding base64 on a returns_secret operation)"
                    )
        assert request is not None and response is not None
        ops.append(Operation(name, spec, request, response))
    if not ops:
        raise TypeError(f"{protocol.__name__} declares no operations")
    return ops


def _holds_secret_bytes(annotation: Any, seen: frozenset[Any] = frozenset()) -> bool:
    """Whether ``SecretBytes`` can appear anywhere in ``annotation``, nested models included.

    Mirrors the detector in ``tests/internal/test_module_contracts.py``: ``T | None``, ``list[T]``,
    ``dict[str, T]`` and a nested model holding one all count; a subclass of ``SecretBytes``, a
    ``NewType`` over it and a PEP 695 alias (``type Payload = SecretBytes``) count; ``type[T]``
    does not, because the field holds the class rather than a value of it.
    """
    origin = typing.get_origin(annotation)
    if origin is typing.Annotated:
        return _holds_secret_bytes(typing.get_args(annotation)[0], seen)
    if isinstance(annotation, typing.TypeAliasType):
        if annotation in seen:  # a self-referencing alias must not recurse for ever
            return False
        return _holds_secret_bytes(annotation.__value__, seen | {annotation})
    if isinstance(annotation, type) and issubclass(annotation, SecretBytes):
        return True
    if (supertype := getattr(annotation, "__supertype__", None)) is not None:
        return _holds_secret_bytes(supertype, seen)  # NewType("X", T)
    if origin is type:
        return False  # type[T] holds the class, not a T
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        if annotation in seen:  # a self-referencing model must not recurse for ever
            return False
        return any(
            _holds_secret_bytes(info.annotation, seen | {annotation})
            for info in annotation.model_fields.values()
        )
    return any(_holds_secret_bytes(arg, seen) for arg in typing.get_args(annotation))
