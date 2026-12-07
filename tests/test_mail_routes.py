# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10 mail routes in the kernel (section 3 *Mail routes*, OpenAgenticFramework#382; #668).

Literal expectations throughout: the three endpoint pairs, the two secret forms, the grammar's
refusals and the message the broker builds are each written out, not derived from the code.
"""

import base64
import json
from datetime import date
from email import message_from_bytes, policy

import pytest
from pydantic import ValidationError

from oaf_kernel.contracts.m05_tools import (
    ConnectionInfo,
    MailEndpoint,
    RouteSpec,
    RouteSpecs,
    mail_route_specs,
)
from oaf_kernel.contracts.m10_runner import (
    ERROR_CODES,
    MAIL_ENDPOINTS,
    EgressAllowlistEntry,
    MailRoute,
    UpstreamRoute,
    mail_endpoint_admitted,
    mail_secret_forms,
)
from oaf_kernel.errors import load_messages
from oaf_kernel.mail_routes import (
    MailCapExceeded,
    MailRequestInvalid,
    build_message,
    dot_stuff,
    imap_date,
    parse_list_query,
    parse_send_body,
    parse_uid,
    sender_valid,
)

SENDER = "agent@example.test"
CONNECTION = ConnectionInfo(
    connection_id="con_mail",
    name="Office mail",
    kind="imap_smtp",
    status="ok",
    secret_hosts=("imap.example.test", "smtp.example.test"),
    secret_id="sec_mail",
)


def _send(**body: object) -> bytes:
    base: dict[str, object] = {"to": ["ana@example.test"], "subject": "Hi", "text": "Hello"}
    base.update(body)
    return json.dumps(base).encode()


# ------------------------------------------------------------------ types


def test_exactly_three_endpoint_pairs_are_admitted() -> None:
    assert MAIL_ENDPOINTS == {
        ("imap", 993, "implicit"),
        ("smtp", 465, "implicit"),
        ("smtp", 587, "starttls"),
    }
    for refused in (
        ("imap", 143, "implicit"),
        ("smtp", 25, "implicit"),
        ("imap", 993, "starttls"),
        ("smtp", 465, "starttls"),
        ("smtp", 587, "implicit"),
        ("imap", 465, "implicit"),
    ):
        assert not mail_endpoint_admitted(*refused), refused


def test_mail_route_carries_a_refused_pair_so_the_broker_can_refuse_it() -> None:
    # A pair outside the three is the broker's 403 upstream_refused, not a route that cannot build.
    route = MailRoute(
        protocol="imap", host="imap.example.test", port=143, tls="implicit", mailboxes=("INBOX",)
    )
    assert (route.kind, route.port, route.secret_field, route.username) == (
        "mail",
        143,
        "password",
        None,
    )


@pytest.mark.parametrize(
    "fields",
    [
        {"host": "IMAP.example.test"},
        {"host": "10.0.0.5:993"},
        {"host": "localhost"},
        {"sender": SENDER},  # a mail_read route has no sender
        {"mailboxes": ()},
        {"mailboxes": ("INBOX", "a b")},
        {"mailboxes": ("[Gmail]/Sent Mail",)},
    ],
)
def test_mail_route_refuses_a_malformed_field(fields: dict[str, object]) -> None:
    base: dict[str, object] = {
        "protocol": "imap",
        "host": "imap.example.test",
        "port": 993,
        "tls": "implicit",
        "mailboxes": ("INBOX",),
    }
    with pytest.raises(ValidationError):
        MailRoute.model_validate(base | fields)


def test_mail_route_allows_exactly_its_templates_requests() -> None:
    from oaf_kernel.contracts.m10_runner import (
        MAIL_READ_ALLOWED,
        MAIL_SEND_ALLOWED,
        AllowedRequest,
    )

    base = {"host": "imap.example.test", "port": 993, "tls": "implicit", "mailboxes": ("INBOX",)}
    assert (
        MailRoute(protocol="imap", allowed=MAIL_READ_ALLOWED, **base).allowed == MAIL_READ_ALLOWED
    )
    extra = (*MAIL_READ_ALLOWED, AllowedRequest(method="POST", path="/mailboxes/{id}/expunge"))
    for allowed in (extra, MAIL_SEND_ALLOWED, MAIL_READ_ALLOWED[:1]):
        with pytest.raises(ValidationError):
            MailRoute(protocol="imap", allowed=allowed, **base)


def test_mailbox_listed_compares_byte_for_byte() -> None:
    route = MailRoute(
        protocol="imap",
        host="imap.example.test",
        port=993,
        tls="implicit",
        mailboxes=("INBOX", "Sent"),
    )
    assert route.mailbox_listed("/mailboxes/INBOX/messages")
    assert route.mailbox_listed("/mailboxes/Sent/messages/7/seen")
    assert not route.mailbox_listed("/mailboxes/inbox/messages")
    assert not route.mailbox_listed("/mailboxes/Trash/messages/7")
    assert route.mailbox_listed("/messages")


def test_mail_secret_forms_are_the_raw_secret_and_the_auth_plain_base64() -> None:
    forms = mail_secret_forms("agent@example.test", 'pa"ss\\word')
    assert forms == (
        "AGFnZW50QGV4YW1wbGUudGVzdABwYSJzc1x3b3Jk",
        'pa"ss\\word',
    )
    assert base64.b64decode(forms[0]) == b'\x00agent@example.test\x00pa"ss\\word'


def test_the_two_codes_are_catalogued_with_their_status_in_both_languages() -> None:
    assert ERROR_CODES["broker.mail_request_invalid"] == 403
    assert ERROR_CODES["broker.mail_cap_exceeded"] == 413
    en, es = load_messages("en"), load_messages("es")
    assert en["broker.mail_request_invalid"] == (
        "oaf-broker: this mail request is not allowed for the route."
    )
    assert en["broker.mail_cap_exceeded"] == (
        "oaf-broker: this message is larger than a run may read or send."
    )
    assert es["broker.mail_request_invalid"] == (
        "oaf-broker: esta solicitud de correo no está permitida para el destino."
    )
    assert es["broker.mail_cap_exceeded"] == (
        "oaf-broker: este mensaje es más grande de lo que una ejecución puede leer o enviar."
    )


def test_an_allowlist_entry_may_name_route_kind_mail() -> None:
    entry = EgressAllowlistEntry(
        target="mail.lan.example", port=993, tenants="all", route_kinds=["mail"], reason="LAN mail"
    )
    assert entry.route_kinds == ["mail"]


# ------------------------------------------------------------------ RouteSpec


def test_mail_route_specs_answer_both_templates_brokered_with_the_handle_never_a_value() -> None:
    read, send = mail_route_specs(
        CONNECTION, imap_host="imap.example.test", smtp_host="smtp.example.test"
    )
    assert (read.route, send.route) == ("con_mail.mail_read", "con_mail.mail_send")
    assert (read.delivery, send.delivery, read.auth, send.auth) == (
        "brokered",
        "brokered",
        "api_key",
        "api_key",
    )
    assert (read.secret_id, read.secret_field) == ("sec_mail", "password")
    assert read.mail == MailEndpoint(
        protocol="imap",
        host="imap.example.test",
        port=993,
        tls="implicit",
        mailboxes=("INBOX", "Sent"),
    )
    assert send.mail == MailEndpoint(
        protocol="smtp", host="smtp.example.test", port=465, tls="implicit"
    )
    assert [(a.method, a.path) for a in read.allowed] == [
        ("GET", "/mailboxes/{id}/messages"),
        ("GET", "/mailboxes/{id}/messages/{number}"),
        ("POST", "/mailboxes/{id}/messages/{number}/seen"),
    ]
    assert [(a.method, a.path) for a in send.allowed] == [("POST", "/messages")]
    assert read.allowed[0].query_keys == {"query", "since", "limit", "unseen", "message_id"}
    # No field holds anything but a handle: the dump has no base URL and no injection header.
    dumped = read.model_dump(mode="json")
    assert "base_url" not in dumped and "inject_header" not in dumped
    assert RouteSpec.model_validate(dumped) == read


def test_port_587_is_starttls_and_a_host_outside_secret_hosts_leaves_its_route_out() -> None:
    (send,) = mail_route_specs(
        CONNECTION, imap_host="imap.elsewhere.test", smtp_host="smtp.example.test", smtp_port=587
    )
    assert send.template == "mail_send"
    assert send.mail is not None and (send.mail.port, send.mail.tls) == (587, "starttls")


def test_broker_route_answers_a_mail_route_and_upstream_route_refuses_a_mail_spec() -> None:
    read, send = mail_route_specs(
        CONNECTION,
        imap_host="imap.example.test",
        smtp_host="smtp.example.test",
        sender="office@example.test",
    )
    route = read.broker_route()
    assert isinstance(route, MailRoute)
    assert (route.protocol, route.host, route.port, route.tls, route.mailboxes) == (
        "imap",
        "imap.example.test",
        993,
        "implicit",
        ("INBOX", "Sent"),
    )
    assert route.admits("GET", "/mailboxes/INBOX/messages", [("limit", "5")])
    assert not route.admits("GET", "/mailboxes/INBOX/messages", [("raw", "ALL")])
    assert not route.admits("DELETE", "/mailboxes/INBOX/messages/4", [])
    smtp = send.broker_route()
    assert isinstance(smtp, MailRoute) and smtp.sender == "office@example.test"
    with pytest.raises(ValueError):
        read.upstream_route()


def test_an_http_spec_still_dumps_byte_for_byte_and_answers_an_upstream_route() -> None:
    old = {
        "route": "con_gh.github_api",
        "connection_id": "con_gh",
        "template": "github_api",
        "delivery": "brokered",
        "base_url": "https://api.github.com",
        "inject_header": "Authorization",
        "inject_scheme": "Bearer",
        "inject_encoding": "raw",
        "secret_id": "sec_gh",
        "secret_field": "token",
        "auth": "api_key",
        "allowed": [{"method": "GET", "path": "/user", "query_keys": [], "query_fixed": []}],
    }
    spec = RouteSpec.model_validate(old)
    assert spec.model_dump(mode="json") == old
    assert isinstance(spec.broker_route(), UpstreamRoute)


@pytest.mark.parametrize(
    "change",
    [
        {"base_url": "https://imap.example.test"},  # a mail spec has no base URL
        {"inject_header": "Authorization"},
        {"template": "mail_send"},  # mail_send speaks SMTP, this endpoint is IMAP
        {"delivery": "injected"},
    ],
)
def test_a_mail_spec_refuses_http_fields_a_wrong_template_or_another_delivery(
    change: dict[str, object],
) -> None:
    (read, _) = mail_route_specs(
        CONNECTION, imap_host="imap.example.test", smtp_host="smtp.example.test"
    )
    dumped = read.model_dump(mode="json") | change
    if "template" in change:
        dumped["route"] = f"con_mail.{change['template']}"
    with pytest.raises(ValidationError):
        RouteSpec.model_validate(dumped)


@pytest.mark.parametrize(
    "mail",
    [
        {"mailboxes": []},  # a mail_read route lists 1 to 10 mailboxes
        {"host": "localhost"},  # not a plain DNS name with a dot
        {"host": "IMAP.example.test"},
        {"mailboxes": ["INBOX", "a b"]},
        {"sender": "office@example.test"},  # a mail_read route has no sender
    ],
)
def test_a_mail_spec_holds_every_rule_the_broker_route_does(mail: dict[str, object]) -> None:
    (read, _) = mail_route_specs(
        CONNECTION, imap_host="imap.example.test", smtp_host="smtp.example.test"
    )
    dumped = read.model_dump(mode="json")
    dumped["mail"] = dumped["mail"] | mail
    with pytest.raises(ValidationError):
        RouteSpec.model_validate(dumped)


def test_a_mail_spec_with_extra_allowed_entries_is_refused() -> None:
    (read, _) = mail_route_specs(
        CONNECTION, imap_host="imap.example.test", smtp_host="smtp.example.test"
    )
    dumped = read.model_dump(mode="json")
    dumped["allowed"] = [*dumped["allowed"], {"method": "DELETE", "path": "/mailboxes/{id}"}]
    with pytest.raises(ValidationError):
        RouteSpec.model_validate(dumped)


@pytest.mark.parametrize("template", ["mail_read", "mail_send"])
def test_an_http_shaped_spec_cannot_use_a_mail_template(template: str) -> None:
    """Round 3: otherwise it would resolve to an ``UpstreamRoute`` and bypass the mail rules."""
    with pytest.raises(ValidationError):
        RouteSpec(
            route=f"con_mail.{template}",
            connection_id="con_mail",
            template=template,
            delivery="brokered",
            base_url="https://imap.example.test",
            inject_header="Authorization",
            secret_id="sec_mail",
            secret_field="password",
            auth="api_key",
            allowed=({"method": "GET", "path": "/"},),  # type: ignore[arg-type]
        )


def test_a_mail_spec_needs_a_mail_template() -> None:
    (read, _) = mail_route_specs(
        CONNECTION, imap_host="imap.example.test", smtp_host="smtp.example.test"
    )
    dumped = read.model_dump(mode="json") | {
        "template": "github_api",
        "route": "con_mail.github_api",
    }
    with pytest.raises(ValidationError):
        RouteSpec.model_validate(dumped)


@pytest.mark.parametrize(
    "sender",
    [
        "agent@example.test\r\nBcc: spy@example.test",
        "agent@example.test;",
        "Ana <agent@example.test>",
        'a"b@example.test',
        "agent",
        "a@b.test, c@d.test",
    ],
)
def test_build_message_refuses_a_sender_outside_the_address_rule(sender: str) -> None:
    """Round 3: the sender may be the secret's user name, so the builder checks it itself."""
    send = parse_send_body(_send(), None)
    with pytest.raises(MailRequestInvalid):
        build_message(send, sender)


def test_an_http_spec_without_its_base_url_is_refused() -> None:
    with pytest.raises(ValidationError):
        RouteSpec(
            route="c.t",
            connection_id="c",
            template="t",
            delivery="brokered",
            secret_id="s",
            secret_field="token",
            auth="api_key",
            allowed=({"method": "GET", "path": "/"},),
        )  # type: ignore[arg-type]


def test_route_specs_answer_round_trips_a_mail_spec() -> None:
    specs = mail_route_specs(
        CONNECTION, imap_host="imap.example.test", smtp_host="smtp.example.test"
    )
    answer = RouteSpecs(routes=list(specs))
    assert RouteSpecs.model_validate_json(answer.model_dump_json()) == answer


# ------------------------------------------------------------------ the list request


def test_list_query_values() -> None:
    assert parse_list_query([]).limit == 20
    parsed = parse_list_query([("query", "Invoice"), ("since", "2026-12-01"), ("limit", "100")])
    assert (parsed.query, parsed.since, parsed.limit) == ("Invoice", date(2026, 12, 1), 100)
    assert parse_list_query([("query", "x" * 200)]).query == "x" * 200
    assert parse_list_query([("query", "año")]).query == "año"
    both = parse_list_query([("unseen", "true"), ("message_id", "<oaf-1@oaf.invalid>")])
    assert (both.unseen, both.message_id) == (True, "<oaf-1@oaf.invalid>")
    assert (parse_list_query([]).unseen, parse_list_query([]).message_id) == (False, None)


@pytest.mark.parametrize(
    "pairs",
    [
        [("query", "")],
        [("query", "x" * 201)],
        [("query", "a\r\nb")],
        [("query", "a\x00b")],
        [("query", "a\nb")],
        [("since", "yesterday")],
        [("since", "2026-13-01")],
        [("limit", "0")],
        [("limit", "101")],
        [("limit", "-1")],
        [("limit", "5"), ("limit", "6")],
        [("unseen", "false")],
        [("unseen", "1")],
        [("message_id", "no-brackets@x")],
        [("message_id", "<a b@x>")],
        [("message_id", "<a@x>\r\nBcc: y")],
        [("message_id", "<" + "a" * 997 + ">")],
        [("raw", "ALL")],
    ],
)
def test_list_query_refuses_a_value_outside_its_grammar(pairs: list[tuple[str, str]]) -> None:
    with pytest.raises(MailRequestInvalid):
        parse_list_query(pairs)


def test_uid_and_imap_date() -> None:
    assert parse_uid("4294967295") == 4294967295
    for bad in ("0", "4294967296", "1e3", ""):
        with pytest.raises(MailRequestInvalid):
            parse_uid(bad)
    assert imap_date(date(2026, 12, 2)) == "2-Dec-2026"


# ------------------------------------------------------------------ the send request


def test_sender_rule() -> None:
    assert sender_valid("agent@example.test")
    for bad in (
        "agent",
        "a@b@c",
        "Ana <a@b.test>",
        "a,b@c.test",
        "a@b.test\r\n",
        "@b.test",
        "a@b;",
        "a@b.test;",
        "a;b@c.test",
        "a@b.test,c@d.test",
        "<a@b.test>",
        'a"b@c.test',
        '"a b"@c.test',
        "a b@c.test",
        "a@b .test",
        "a\r\nBcc: x@y.test",
        "a(comment)@b.test",
        "a..b@c.test",
        ".a@b.test",
        "a@-b.test",
        "a@b",
        "a\\b@c.test",
        "a@[10.0.0.1]",
    ):
        assert not sender_valid(bad), bad
    for good in ("a.b+tag@mail.example.test", "o'neil@x.example", "x_y-z@sub.example.co"):
        assert sender_valid(good), good


@pytest.mark.parametrize(
    "body",
    [
        _send(**{"from": "boss@example.test"}),  # a from the connection does not own
        _send(headers={"Bcc": "spy@example.test"}),
        _send(headers={"Return-Path": "<x@example.test>"}),
        _send(headers={"Message-ID": "<a@b>\r\nBcc: spy@example.test"}),
        _send(to=[f"r{i}@example.test" for i in range(21)]),
        _send(
            to=[f"r{i}@example.test" for i in range(15)],
            cc=[f"c{i}@example.test" for i in range(6)],
        ),
        _send(to=[]),
        _send(to=["a@example.test, b@example.test"]),
        _send(subject="Hi\r\nBcc: spy@example.test"),
        _send(subject="x" * 999),
        _send(subject="Hi\u2028Bcc: spy@example.test"),
        _send(subject="Hi\x0bthere"),
        _send(subject="Hi\x85there"),
        _send(bcc=["spy@example.test"]),
        _send(
            attachments=[
                {"filename": "a\r\n.txt", "content_type": "text/plain", "content_base64": "aGk="}
            ]
        ),
        _send(
            attachments=[
                {
                    "filename": "a.txt",
                    "content_type": "text/plain; charset=x",
                    "content_base64": "aGk=",
                }
            ]
        ),
        _send(
            attachments=[
                {"filename": "a.txt", "content_type": "text/plain", "content_base64": "not base64!"}
            ]
        ),
        # One leaf part: a nested message or MIME structure is refused (round 1).
        _send(
            attachments=[
                {"filename": "a.eml", "content_type": "message/rfc822", "content_base64": "aGk="}
            ]
        ),
        _send(
            attachments=[
                {"filename": "a", "content_type": "Multipart/mixed", "content_base64": "aGk="}
            ]
        ),
        b"not json",
        b"[]",
    ],
)
def test_send_body_refuses_what_is_outside_the_grammar(body: bytes) -> None:
    with pytest.raises(MailRequestInvalid):
        parse_send_body(body, SENDER)


def test_a_from_is_kept_when_the_sender_comes_from_the_secret_and_checked_at_build() -> None:
    send = parse_send_body(_send(**{"from": "boss@example.test"}), None)
    assert send.from_address == "boss@example.test"
    with pytest.raises(MailRequestInvalid):
        build_message(send, SENDER)
    assert b"From: boss@example.test" in build_message(send, "boss@example.test")


def test_a_from_equal_to_the_sender_is_admitted() -> None:
    assert parse_send_body(_send(**{"from": SENDER}), SENDER).to == ("ana@example.test",)


def test_the_message_is_built_by_the_broker_from_the_fields() -> None:
    send = parse_send_body(
        _send(
            cc=["bo@example.test"],
            subject="Año nuevo",
            text="line one\nline two\r.\n.\nend",
            html="<p>hi</p>",
            headers={"message-id": "<oaf-1@oaf.invalid>", "In-Reply-To": "<x@y>"},
            attachments=[
                {
                    "filename": "ñ.txt",
                    "content_type": "Text/Plain",
                    "content_base64": base64.b64encode(b"data").decode(),
                }
            ],
        ),
        SENDER,
    )
    raw = build_message(send, SENDER, now=0)
    assert b"\n" not in raw.replace(b"\r\n", b"")  # every line ending is CRLF
    parsed = message_from_bytes(raw, policy=policy.default)
    assert (parsed["From"], parsed["To"], parsed["Cc"]) == (
        SENDER,
        "ana@example.test",
        "bo@example.test",
    )
    assert parsed["Subject"] == "Año nuevo"
    assert b"Subject: =?utf-8?" in raw
    assert (parsed["Message-ID"], parsed["In-Reply-To"]) == ("<oaf-1@oaf.invalid>", "<x@y>")
    assert b"Date: Thu, 01 Jan 1970 00:00:00 +0000\r\n" in raw
    body = parsed.get_body(preferencelist=("plain",))
    assert body is not None
    assert body.get_content() == "line one\r\nline two\r\n.\r\n.\r\nend\r\n"
    assert body["Content-Transfer-Encoding"] == "base64"
    attachment = next(parsed.iter_attachments())
    assert (attachment.get_filename(), attachment.get_content()) == ("ñ.txt", "data")
    # No line of the encoded message is a lone dot before the broker's end-of-data.
    assert b"\r\n.\r\n" not in raw


def test_a_message_over_ten_mib_after_encoding_is_refused() -> None:
    big = base64.b64encode(b"\x00" * (8 * 1024 * 1024)).decode()
    send = parse_send_body(
        _send(
            attachments=[
                {
                    "filename": "a.bin",
                    "content_type": "application/octet-stream",
                    "content_base64": big,
                }
            ]
        ),
        SENDER,
    )
    with pytest.raises(MailCapExceeded):
        build_message(send, SENDER)


def test_dot_stuffing_frames_data_with_one_end_of_data() -> None:
    assert dot_stuff(b"a\n.\r.x\r\nb") == b"a\r\n..\r\n..x\r\nb\r\n.\r\n"
    assert dot_stuff(b"a\r\n") == b"a\r\n.\r\n"
