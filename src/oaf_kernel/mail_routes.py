# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10 mail routes: the grammar of the four requests and the message the broker builds.

Source: ``docs/architecture/contracts/M10-runner.md`` section 3 *Mail routes* (amended 2026-11-20,
OpenAgenticFramework#382; ruling P4S-42), in the glue repository. The broker (``oaf-runner``) and
its tests read these rules from one place, as they read ``AllowedRequest.admits`` and
``receive_pack_commands_allowed``.

What is here is what a box can put in a request and what the broker derives from it, never a
socket:

* ``parse_list_query`` -- the list request's ``query``, ``since`` and ``limit`` values. The
  allowlist has already refused an unknown key; this refuses a known key's value.
* ``parse_uid`` -- the ``{number}`` segment as an IMAP UID.
* ``parse_send_body`` -- the send request's JSON body, and ``build_message`` the RFC 5322 message
  the broker writes from it: MIME structure, headers and transfer encodings are the broker's, so
  the box never supplies raw message bytes. ``dot_stuff`` is the SMTP ``DATA`` framing.
* ``sender_valid`` -- M05's rule for one address, which ``sender`` and every recipient meet.

Every refusal is ``MailRequestInvalid`` (403 ``broker.mail_request_invalid``) or
``MailCapExceeded`` (413 ``broker.mail_cap_exceeded``). Neither carries the refused value.
"""

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from datetime import date
from email import policy
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from oaf_kernel.contracts.m10_runner import (
    MAIL_LIST_LIMIT_DEFAULT,
    MAIL_LIST_LIMIT_MAX,
    MAIL_MAX_RECIPIENTS,
    MAIL_MAX_SENT_BYTES,
)

__all__ = [
    "MAIL_SEND_HEADERS",
    "MAX_QUERY_BYTES",
    "MAX_SUBJECT_BYTES",
    "MailAttachment",
    "MailCapExceeded",
    "MailListQuery",
    "MailRequestInvalid",
    "MailSend",
    "build_message",
    "dot_stuff",
    "imap_date",
    "parse_list_query",
    "parse_send_body",
    "parse_uid",
    "sender_valid",
]

#: ``query`` is a subject-or-sender substring of 1 to 200 bytes of UTF-8.
MAX_QUERY_BYTES = 200
#: ``subject`` and an attachment's ``filename``: 0 to 998 bytes of UTF-8 on one line.
MAX_SUBJECT_BYTES = 998
#: The only headers a send may set, each one line of printable ASCII.
MAIL_SEND_HEADERS: tuple[str, ...] = ("In-Reply-To", "References", "Message-ID")
_HEADER_BY_LOWER = {name.lower(): name for name in MAIL_SEND_HEADERS}
_SEND_KEYS = frozenset({"to", "cc", "subject", "text", "html", "headers", "attachments", "from"})
_ATTACHMENT_KEYS = frozenset({"filename", "content_type", "content_base64"})
#: NUL and every character ``str.splitlines`` breaks a line at, so no field can hold a line break
#: in any reading of one.
_BREAKS = re.compile("[\x00\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")
_PRINTABLE_LINE = re.compile(r"[\x20-\x7e]{1,998}")
#: One ``Message-ID`` value: printable ASCII with no space, in angle brackets, at most 998 bytes.
_MESSAGE_ID = re.compile(r"<[\x21-\x3b\x3d\x3f-\x7e]{1,996}>")
# One RFC 5322 ``addr-spec`` in its dot-atom form only: atext runs joined by single dots on the
# left, DNS-style labels on the right. No quoted local part, no comment, no whitespace and none of
# the specials (``( ) < > [ ] : ; @ \ , . "`` outside their places), so nothing in an address can be
# read as header syntax (#668 review round 2). A display name ("Ana <a@b>") is not one address.
_ATEXT = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_ADDRESS = re.compile(rf"(?=.{{3,254}}$){_ATEXT}(?:\.{_ATEXT})*@{_LABEL}(?:\.{_LABEL})+")
_TOKEN = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"  # RFC 2045 token
_CONTENT_TYPE = re.compile(rf"{_TOKEN}/{_TOKEN}")
_DIGITS = re.compile(r"[0-9]{1,10}")
_ISO_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_UID_MAX = 2**32 - 1
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
#: The policy the message is written under: CRLF line endings, as SMTP carries them.
SMTP_POLICY = policy.SMTP


class MailRequestInvalid(ValueError):
    """403 ``broker.mail_request_invalid``: a value or a send body outside the route's grammar."""


class MailCapExceeded(ValueError):
    """413 ``broker.mail_cap_exceeded``: a message over the read or send cap."""


@dataclass(frozen=True)
class MailListQuery:
    """The list request's values: ``query``, ``since`` and ``message_id`` absent are ``None``;
    ``unseen`` is the search's ``UNSEEN`` (amended 2026-12-02, #668 review round 1)."""

    query: str | None
    since: date | None
    limit: int
    unseen: bool = False
    message_id: str | None = None


@dataclass(frozen=True)
class MailAttachment:
    filename: str
    content_type: str
    content: bytes = field(repr=False)


@dataclass(frozen=True)
class MailSend:
    """The send request's body, checked. ``headers`` holds canonical names only."""

    to: tuple[str, ...]
    cc: tuple[str, ...]
    subject: str
    text: str
    html: str | None
    headers: tuple[tuple[str, str], ...]
    attachments: tuple[MailAttachment, ...]
    #: The body's own ``from``, when it named one: equal to the sender, or the send is refused.
    from_address: str | None = None

    @property
    def recipients(self) -> tuple[str, ...]:
        """``RCPT TO`` once per recipient, in the order given, ``to`` then ``cc``."""
        return (*self.to, *self.cc)


def _invalid() -> MailRequestInvalid:
    return MailRequestInvalid("the mail request is outside the route's grammar")


def sender_valid(address: str) -> bool:
    """Whether ``address`` is one address by M05's ``sender`` rule."""
    return _ADDRESS.fullmatch(address) is not None and len(address.partition("@")[0]) <= 64


def parse_list_query(pairs: list[tuple[str, str]]) -> MailListQuery:
    """The list request's ``query``, ``since`` and ``limit`` (each at most once). ``pairs`` are
    the decoded query pairs with repeats kept, as ``AllowedRequest.admits`` reads them."""
    seen: dict[str, str] = {}
    for key, value in pairs:
        if key in seen or key not in ("query", "since", "limit", "unseen", "message_id"):
            raise _invalid()
        seen[key] = value
    query = seen.get("query")
    if query is not None:
        raw = query.encode("utf-8", "surrogatepass")
        if not 1 <= len(raw) <= MAX_QUERY_BYTES or _BREAKS.search(query):
            raise _invalid()
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            raise _invalid() from None
    since: date | None = None
    if "since" in seen:
        if _ISO_DATE.fullmatch(seen["since"]) is None:
            raise _invalid()
        try:
            since = date.fromisoformat(seen["since"])
        except ValueError:
            raise _invalid() from None
    limit = MAIL_LIST_LIMIT_DEFAULT
    if "limit" in seen:
        if _DIGITS.fullmatch(seen["limit"]) is None:
            raise _invalid()
        limit = int(seen["limit"])
        if not 1 <= limit <= MAIL_LIST_LIMIT_MAX:
            raise _invalid()
    if seen.get("unseen", "true") != "true":
        raise _invalid()
    message_id = seen.get("message_id")
    if message_id is not None and _MESSAGE_ID.fullmatch(message_id) is None:
        raise _invalid()
    return MailListQuery(
        query=query, since=since, limit=limit, unseen="unseen" in seen, message_id=message_id
    )


def parse_uid(segment: str) -> int:
    """The ``{number}`` segment as an IMAP UID, 1 to 2**32 - 1."""
    if _DIGITS.fullmatch(segment) is None:
        raise _invalid()
    uid = int(segment)
    if not 1 <= uid <= _UID_MAX:
        raise _invalid()
    return uid


def imap_date(day: date) -> str:
    """``day`` as IMAP's ``date`` (RFC 3501): ``2-Dec-2026``."""
    return f"{day.day}-{_MONTHS[day.month - 1]}-{day.year}"


def _one_line(value: object, *, empty: bool) -> str:
    if not isinstance(value, str) or _BREAKS.search(value):
        raise _invalid()
    if len(value.encode("utf-8", "surrogatepass")) > MAX_SUBJECT_BYTES or (not empty and not value):
        raise _invalid()
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise _invalid() from None
    return value


def _addresses(value: object, *, required: bool) -> tuple[str, ...]:
    if value is None and not required:
        return ()
    if not isinstance(value, list) or (required and not value):
        raise _invalid()
    if not all(isinstance(a, str) and sender_valid(a) for a in value):
        raise _invalid()
    return tuple(value)


def _text(value: object) -> str:
    if not isinstance(value, str):
        raise _invalid()
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise _invalid() from None
    return _canonical(value)


def _canonical(value: str) -> str:
    """Every bare ``LF`` and bare ``CR`` becomes ``CRLF``, before anything else."""
    return re.sub(r"\r\n|\r|\n", "\r\n", value)


def parse_send_body(body: bytes, sender: str | None) -> MailSend:
    """The send request's JSON body, checked against every rule of section 3 *The send request's
    body*. ``sender`` is the connection's own: a ``from`` naming anything else is refused, never
    rewritten. ``None`` when the sender is the user name the broker reads from the secret
    (amended 2026-12-02, OpenAgenticFramework#668): the body's ``from`` is then kept as
    ``from_address`` for the caller to compare once it knows the sender. The body cap is the
    caller's, on the bytes it read."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _invalid() from None
    if not isinstance(data, dict) or not set(data) <= _SEND_KEYS:
        raise _invalid()
    from_address = data.get("from")
    if "from" in data and (
        not isinstance(from_address, str) or (sender is not None and from_address != sender)
    ):
        raise _invalid()
    if "subject" not in data or "text" not in data:
        raise _invalid()
    to = _addresses(data.get("to"), required=True)
    cc = _addresses(data.get("cc"), required=False)
    if len(to) + len(cc) > MAIL_MAX_RECIPIENTS:
        raise _invalid()
    subject = _one_line(data["subject"], empty=True)
    text = _text(data["text"])
    html = _text(data["html"]) if data.get("html") is not None else None
    headers: list[tuple[str, str]] = []
    given = data.get("headers")
    if given is not None:
        if not isinstance(given, dict):
            raise _invalid()
        names: set[str] = set()
        for name, value in given.items():
            canonical = _HEADER_BY_LOWER.get(str(name).lower())
            if canonical is None or canonical in names:
                raise _invalid()
            if not isinstance(value, str) or _PRINTABLE_LINE.fullmatch(value) is None:
                raise _invalid()
            names.add(canonical)
            headers.append((canonical, value))
    attachments: list[MailAttachment] = []
    listed = data.get("attachments")
    if listed is not None:
        if not isinstance(listed, list):
            raise _invalid()
        for item in listed:
            if not isinstance(item, dict) or set(item) != _ATTACHMENT_KEYS:
                raise _invalid()
            content_type = item["content_type"]
            if not isinstance(content_type, str) or not _CONTENT_TYPE.fullmatch(content_type):
                raise _invalid()
            if content_type.lower().partition("/")[0] in ("message", "multipart"):
                # One leaf part: the box never supplies a nested message or MIME structure.
                raise _invalid()
            encoded = item["content_base64"]
            if not isinstance(encoded, str):
                raise _invalid()
            try:
                content = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError):
                raise _invalid() from None
            attachments.append(
                MailAttachment(
                    filename=_one_line(item["filename"], empty=False),
                    content_type=content_type.lower(),
                    content=content,
                )
            )
    return MailSend(
        to=to,
        cc=cc,
        subject=subject,
        text=text,
        html=html,
        headers=tuple(headers),
        attachments=tuple(attachments),
        from_address=from_address,
    )


def build_message(send: MailSend, sender: str, *, now: float | None = None) -> bytes:
    """The message the broker sends, with ``CRLF`` line endings: ``From`` is ``sender`` and
    nothing else; a non-ASCII subject is written as RFC 2047 encoded-words and a filename with RFC
    2231; every text part is ``base64``, so no line of the encoded body can be a lone ``.``. A
    ``Message-ID`` comes from ``headers`` or is made here. Over ``MAIL_MAX_SENT_BYTES`` after
    encoding is ``MailCapExceeded``; a body ``from`` other than ``sender`` is
    ``MailRequestInvalid``."""
    if not sender_valid(sender):
        # The sender may be the secret's user name (amended 2026-12-02, #668): it goes into
        # ``From`` and the ``Message-ID``'s domain, so it is held to the address rule here too.
        raise _invalid()
    if send.from_address is not None and send.from_address != sender:
        raise _invalid()
    message = EmailMessage(policy=SMTP_POLICY)
    message["From"] = sender
    message["To"] = ", ".join(send.to)
    if send.cc:
        message["Cc"] = ", ".join(send.cc)
    message["Subject"] = send.subject
    message["Date"] = formatdate(now, usegmt=True)
    given = dict(send.headers)
    domain = sender.rpartition("@")[2]
    message["Message-ID"] = given.get("Message-ID") or make_msgid(domain=domain)
    for name in ("In-Reply-To", "References"):
        if name in given:
            message[name] = given[name]
    message.set_content(send.text, subtype="plain", charset="utf-8", cte="base64")
    if send.html is not None:
        message.add_alternative(send.html, subtype="html", charset="utf-8", cte="base64")
    for attachment in send.attachments:
        maintype, _, subtype = attachment.content_type.partition("/")
        message.add_attachment(
            attachment.content, maintype=maintype, subtype=subtype, filename=attachment.filename
        )
    raw = message.as_bytes(policy=SMTP_POLICY)
    if len(raw) > MAIL_MAX_SENT_BYTES:
        raise MailCapExceeded("the message is over the send cap")
    return raw


def dot_stuff(message: bytes) -> bytes:
    """``message`` framed for SMTP ``DATA``: every line ending made ``CRLF``, every line starting
    with ``.`` given a second one, and the broker's own end-of-data ``CRLF . CRLF`` appended. So no
    line of what is sent is a lone ``.`` before that end, under any reading of line endings."""
    lines = re.split(rb"\r\n|\r|\n", message)
    if lines and lines[-1] == b"":
        lines.pop()
    stuffed = [b"." + line if line.startswith(b".") else line for line in lines]
    return b"\r\n".join(stuffed) + b"\r\n.\r\n"
