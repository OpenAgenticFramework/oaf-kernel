# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import base64
import logging
import secrets
import sys
import time
from typing import NamedTuple

import pytest

from oaf_kernel.logmask import (
    _MAX_CANDIDATES,
    _MAX_HASHED_BYTES,
    WINDOW,
    MaskingFilter,
    _forms_of,
)
from oaf_kernel.redaction import REDACTED

PLANTED = "sk-live-PLANTED"


def make_record(msg: str, args=None, exc_info=None, stack_info=None) -> logging.LogRecord:  # type: ignore[no-untyped-def]
    return logging.LogRecord(
        "t", logging.ERROR, __file__, 1, msg, args, exc_info, func=None, sinfo=stack_info
    )


def test_masking_filter_masks_message_args_and_exception(caplog):
    f = MaskingFilter()
    f.remember(PLANTED)
    caplog.handler.addFilter(f)
    log = logging.getLogger("planted")
    try:
        raise RuntimeError(f"upstream said {PLANTED}")
    except RuntimeError:
        log.error("plain %s and %s", PLANTED, {"k": PLANTED}, exc_info=True, stack_info=True)
    log.error(f"fstring {PLANTED}")
    assert PLANTED not in caplog.text
    for rec in caplog.records:
        assert PLANTED not in rec.getMessage()
        assert PLANTED not in str(rec.exc_text) and PLANTED not in str(rec.stack_info)
    assert REDACTED in caplog.text
    assert "RuntimeError" in caplog.text  # the traceback survives, only the value is masked


def test_filter_never_drops_a_record():
    f = MaskingFilter()
    f.remember(PLANTED)
    assert f.filter(make_record(f"x {PLANTED}")) is True


def test_masks_in_args_dict_and_tuple_and_non_str_args():
    f = MaskingFilter()
    f.remember(PLANTED)

    class Holder:
        def __str__(self) -> str:
            return f"holder({PLANTED})"

    rec = make_record("%s|%s|%d", (PLANTED, Holder(), 3))
    f.filter(rec)
    assert PLANTED not in rec.getMessage() and rec.getMessage().endswith("|3")
    rec = make_record("%(a)s", ({"a": PLANTED},))
    f.filter(rec)
    assert PLANTED not in rec.getMessage()


def test_exc_info_tuple_with_chained_cause_is_masked():
    f = MaskingFilter()
    f.remember(PLANTED)
    try:
        try:
            raise ValueError(PLANTED)
        except ValueError as inner:
            raise RuntimeError("outer") from inner
    except RuntimeError:
        rec = make_record("boom", exc_info=sys.exc_info())
    f.filter(rec)
    assert PLANTED not in rec.exc_text and "RuntimeError" in rec.exc_text


def test_bad_format_string_does_not_raise_or_leak():
    f = MaskingFilter()
    f.remember(PLANTED)
    rec = make_record(f"{PLANTED} %d %d", (1,))
    assert f.filter(rec) is True
    assert PLANTED not in str(rec.msg) and PLANTED not in str(rec.args)


def test_unremembered_text_is_untouched():
    f = MaskingFilter()
    f.remember(PLANTED)
    rec = make_record("nothing to see %s", ("here",))
    f.filter(rec)
    assert rec.getMessage() == "nothing to see here"


def test_base64_and_hex_forms_are_masked():
    f = MaskingFilter()
    value = "sk-live-PLANTED-" + secrets.token_hex(6)
    f.remember(value)
    raw = value.encode()
    for form in (
        base64.b64encode(raw).decode(),
        base64.urlsafe_b64encode(raw).decode(),
        raw.hex(),
        raw.hex().upper(),
        raw.hex().swapcase(),
    ):
        assert f.mask(f"x {form} y") == f"x {REDACTED} y", form


def test_encoded_forms_are_masked_in_records(caplog):
    f = MaskingFilter()
    f.remember(PLANTED)
    caplog.handler.addFilter(f)
    b64 = base64.b64encode(PLANTED.encode()).decode()
    logging.getLogger("enc").error("header %s hex %s", b64, PLANTED.encode().hex())
    assert b64 not in caplog.text and PLANTED.encode().hex() not in caplog.text


def test_masking_at_every_alignment():
    f = MaskingFilter()
    value = "sk-live-" + secrets.token_hex(8)
    f.remember(value)
    for pad in range(40):
        assert f.mask("." * pad + value + "." * 3) == "." * pad + REDACTED + "..."


def test_overlapping_matches_collapse_to_one_mask():
    f = MaskingFilter()
    f.remember("sk-live-ABCDEFGH")
    f.remember("live-ABCDEFGH-and")
    assert f.mask("x sk-live-ABCDEFGH-and y") == f"x {REDACTED} y"


def test_adjacent_and_repeated_occurrences():
    f = MaskingFilter()
    f.remember(PLANTED)
    out = f.mask(f"{PLANTED}{PLANTED} a {PLANTED}")
    assert out == f"{REDACTED} a {REDACTED}"  # touching matches merge into one mask


def test_longest_value_wins_when_one_extends_another():
    f = MaskingFilter()
    f.remember("sk-live-ABCDEFGH")
    f.remember("sk-live-ABCDEFGH-and-more-chars")
    assert f.mask("k=sk-live-ABCDEFGH-and-more-chars!") == f"k={REDACTED}!"


@pytest.mark.parametrize("length", [4, 5, 7, 8, 9, 14, 15, 16, 17, 40])
def test_values_of_every_length_class_are_masked(length):
    value = ("Zq9" * 20)[:length]
    f = MaskingFilter()
    f.remember(value)
    assert f.mask(f"a {value} b") == f"a {REDACTED} b"
    assert f.mask(f"a {value[:-1]} b") == f"a {value[:-1]} b"


def test_non_ascii_values():
    f = MaskingFilter()
    f.remember("clave-secreta-ñandú-7")
    assert "ñandú" not in f.mask("x clave-secreta-ñandú-7 y")


@pytest.mark.parametrize("value", ["", "Q", "Q9", "Q9z"])
def test_values_under_four_characters_are_refused_without_echoing_them(value):
    with pytest.raises(ValueError) as e:
        MaskingFilter().remember(value)
    assert "4 characters" in str(e.value) and (value == "" or value not in str(e.value))


@pytest.mark.parametrize("value", ["abcd", "abcdefg", "Zq9kx"])
def test_short_secrets_are_masked_in_every_log_field_and_encoding(value):
    f = MaskingFilter()
    f.remember(value)
    try:
        raise RuntimeError(f"bad {value}")
    except RuntimeError:
        exc = sys.exc_info()
    rec = make_record("msg %s", (value,), exc_info=exc, stack_info=f"stack {value}")
    f.filter(rec)
    assert value not in rec.getMessage()
    assert value not in rec.exc_text and value not in rec.stack_info
    raw = value.encode()
    for form in (base64.b64encode(raw).decode(), raw.hex()):
        assert f.mask(f"<{form}>") == f"<{REDACTED}>"
    assert f.mask(f"x{value}y {value}") == f"x{REDACTED}y {REDACTED}"


def _no_live_form(f: MaskingFilter, text: str) -> bool:
    return not f._spans(text)  # noqa: SLF001


@pytest.mark.parametrize("secret", [REDACTED, "secret", "[secr", "cret]"])
def test_marker_that_contains_a_remembered_form_is_replaced_by_nothing(secret):
    f = MaskingFilter()
    f.remember(secret)
    forms = [*_forms_of(secret)]
    out = f.mask(f"a {secret} b {secret}")
    assert out == "a  b "
    assert _no_live_form(f, out) and not any(form in out for form in forms)
    # the whole-field fallback leaks nothing either
    g = MaskingFilter()
    g.remember(secret)
    g.remember(f"x{secret}y")
    assert not any(form in g.mask(f"x{secret}y") for form in forms)


def test_replacement_cannot_assemble_another_remembered_value():
    f = MaskingFilter()
    f.remember("abcdefgh")
    f.remember(f"a{REDACTED}b")
    out = f.mask("aabcdefghb")
    assert "abcdefgh" not in out and f"a{REDACTED}b" not in out
    assert out == REDACTED
    assert f.mask("Q aabcdefghb Q") == f"Q {REDACTED} Q"  # settles on the second pass


def test_masking_reaches_a_fixed_point_within_three_passes():
    f = MaskingFilter()
    f.remember("abcdefgh")
    f.remember(f"a{REDACTED}b")
    f.remember(f"x{REDACTED}y")
    # three nested layers: each pass exposes the next remembered value
    assert f.mask("xaabcdefghby") == REDACTED
    assert f.mask("Q xaabcdefghby Q") == f"Q {REDACTED} Q"  # needs all three passes


def test_entries_expire_after_ttl():
    now = [1000.0]
    f = MaskingFilter(clock=lambda: now[0])
    f.remember(PLANTED, ttl_s=10)
    f.remember("other-secret-value", ttl_s=100)
    assert PLANTED not in f.mask(PLANTED)
    now[0] += 9
    assert PLANTED not in f.mask(PLANTED)
    now[0] += 2
    assert f.mask(PLANTED) == PLANTED
    assert "other-secret-value" not in f.mask("other-secret-value")


def test_remembering_again_extends_the_expiry():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0])
    f.remember(PLANTED, ttl_s=10)
    now[0] = 8
    f.remember(PLANTED, ttl_s=10)
    now[0] = 15
    assert PLANTED not in f.mask(PLANTED)


def _tables(f: MaskingFilter) -> list[dict]:  # type: ignore[type-arg]
    out: list[dict] = [f._values]  # type: ignore[type-arg]  # noqa: SLF001
    for t in (f._plain, f._hex):  # noqa: SLF001
        out += [t.full, t.tails, t.w1, t.w2, t.w2first, t.wlen, t.short]
    return out


def test_expired_entries_are_dropped_from_memory():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0])
    for i in range(50):
        f.remember(f"expiring-value-{i:04d}", ttl_s=5)
    f.remember("short", ttl_s=5)
    assert f.entry_count == 51
    now[0] = 6  # well inside the old 30 s sweep interval: every remember sweeps
    f.remember("fresh-value-0001", ttl_s=5)
    assert f.entry_count == 1
    now[0] = 12
    f.mask("anything")  # a scan sweeps too
    assert f.entry_count == 0
    assert all(not t for t in _tables(f))


def test_overflow_fails_closed_and_never_drops_a_live_value():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0], max_values=1)
    f.remember("alpha-secret", ttl_s=100)
    f.remember("bravo-secret", ttl_s=200)  # refused: the cap is full of live values
    assert f.entry_count == 1 and f.saturated
    assert f.mask("alpha-secret") == ""  # still protected
    assert f.mask("bravo-secret") == ""  # never indexed, so the whole field is dropped
    assert f.mask("nothing secret here") == ""  # every field while saturated
    assert f.mask("") == ""
    now[0] = 150  # alpha expired and room is free, but the refused value may still be live
    assert f.entry_count == 0 and f.saturated
    assert f.mask("bravo-secret") == ""
    now[0] = 201
    assert not f.saturated
    assert f.mask("anything") == "anything"


def test_refreshing_a_value_at_the_cap_is_not_a_refusal():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0], max_values=1)
    f.remember("alpha-secret", ttl_s=100)
    f.remember("alpha-secret", ttl_s=300)
    assert not f.saturated
    assert f.mask("alpha-secret") == REDACTED


def test_saturated_filter_returns_nothing_so_the_marker_cannot_leak_a_refused_value():
    for refused in ("secret", "[secret]", "cret]", "[secr"):
        f = MaskingFilter(clock=lambda: 0.0, max_values=1)
        f.remember("holder-value", ttl_s=100)
        f.remember(refused, ttl_s=100)
        assert f.saturated
        out = f.mask("anything")
        assert out == "" and refused not in out


def test_nothing_is_indexed_past_the_cap():
    f = MaskingFilter(clock=lambda: 0.0, max_values=3)
    for i in range(50):
        f.remember(f"secret-value-{i:04d}", ttl_s=100)
    assert f.entry_count == 3
    assert len(f._plain.full) + len(f._hex.full) <= 3 * 4 and len(f._values) == 3  # noqa: SLF001


def test_entry_count_sweeps_expired_values():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0])
    f.remember("expiring-value", ttl_s=5)
    now[0] = 6
    assert f.entry_count == 0
    assert all(not t for t in _tables(f))


def test_default_cap_is_ten_thousand_and_must_be_positive():
    assert MaskingFilter()._max_values == 10_000  # noqa: SLF001
    with pytest.raises(ValueError):
        MaskingFilter(max_values=0)


def test_refreshing_does_not_grow_the_heap_without_bound():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0])
    for i in range(5000):
        now[0] = i * 0.001
        f.remember(PLANTED, ttl_s=1000)
    assert len(f._heap) < 100  # noqa: SLF001


def test_ttl_must_be_positive():
    with pytest.raises(ValueError):
        MaskingFilter().remember(PLANTED, ttl_s=0)


def _walk_text(root: object, skip: frozenset[int] = frozenset()) -> list[str]:
    """Every str and bytes reachable from ``root``, as text, through containers, instance
    dictionaries, slots and closures. Objects whose ``id`` is in ``skip`` are not entered."""
    seen: set[int] = set(skip)
    out: list[str] = []
    stack: list[object] = [root]
    while stack:
        obj = stack.pop()
        if id(obj) in seen:
            continue
        seen.add(id(obj))
        if isinstance(obj, str):
            out.append(obj)
        elif isinstance(obj, bytes | bytearray):
            out.append(bytes(obj).decode("latin-1"))
        elif isinstance(obj, dict):
            stack.extend([*obj.keys(), *obj.values()])
        elif isinstance(obj, list | tuple | set | frozenset):
            stack.extend(obj)
        elif callable(obj) and getattr(obj, "__closure__", None):
            stack.extend(c.cell_contents for c in obj.__closure__)  # type: ignore[attr-defined]
        elif hasattr(obj, "__dict__"):
            stack.append(vars(obj))
        if hasattr(type(obj), "__slots__"):
            stack.extend(getattr(obj, n, None) for n in type(obj).__slots__)
    return out


def test_filter_holds_no_plaintext_of_remembered_values():
    value = "sk-live-" + secrets.token_hex(12)
    f = MaskingFilter(clock=lambda: 0.0)
    f.remember(value)
    short = "Zq9kx"
    f.remember(short)
    f.mask(f"some message {value} and {short} more")  # a scan must not leave anything behind either
    texts = _walk_text(f)
    assert len(texts) > 5  # the walk reached the index, not just the surface
    blob = "\n".join(texts)
    forms = _forms_of(value) | _forms_of(short) | {value.encode().hex(), short.encode().hex()}
    for form in forms:
        assert form not in blob
        if len(form) > 5:  # a 5-character value has 4-character runs that are just letters
            assert all(form[i : i + 4] not in blob for i in range(len(form) - 3)), form
    # byte strings, rendered as hex or base64, do not hold a form either
    for t in texts:
        raw = t.encode("latin-1")
        rendered = (
            raw.hex(),
            base64.b64encode(raw).decode(),
            base64.urlsafe_b64encode(raw).decode(),
        )
        assert not any(form in r for form in forms for r in rendered)


def test_hash_key_is_per_filter():
    a, b = MaskingFilter(), MaskingFilter()
    assert a._key != b._key  # noqa: SLF001


# ---- cost: counted in hashes, not timed -----------------------------------------------------
#
# These scans assert how much work they do, never how long it takes. A wall-clock bound measures
# the runner as much as the filter: on the loaded shared runners the 0.2 s bound these tests used
# to carry measured 0.271 s and failed pull requests that had not touched this module. Hash counts
# do not move with the load on the box, and they grow exactly the way the algorithm does, so a
# linear-time claim becomes an assertion rather than a stopwatch reading.


class _CountingHasher:
    """A keyed hasher that reports the bytes it is fed back to a ``_Work``."""

    __slots__ = ("_inner", "_work")

    def __init__(self, inner, work):  # type: ignore[no-untyped-def]
        self._inner, self._work = inner, work

    def update(self, data: bytes) -> None:
        self._work.hashed_bytes += len(data)
        self._inner.update(data)

    def digest(self) -> bytes:
        return self._inner.digest()  # type: ignore[no-any-return]


class _CountingKeyed:
    """Stands in for ``MaskingFilter._keyed``, counting the hashes copied from it."""

    __slots__ = ("_inner", "_work")

    def __init__(self, inner, work):  # type: ignore[no-untyped-def]
        self._inner, self._work = inner, work

    def copy(self) -> _CountingHasher:
        self._work.hashes += 1
        return _CountingHasher(self._inner.copy(), self._work)


class _Work:
    """The work one ``mask`` call does, in operations.

    Every keyed hash in ``logmask`` is made by copying the filter's ``_keyed`` prototype -- both
    ``_digest`` and the inline window loop of ``_scan`` do -- so standing in for it counts every
    hash and every byte hashed, wherever it happens. Standing in for ``_verify`` counts the
    candidate spans each window hit proposes, which is the cost ADR 0016 point 9 names for
    secrets that share a long prefix.

    Both numbers are needed to catch a scan that has gone quadratic: one that rescans a suffix
    keeps the hash count linear and multiplies the bytes, and one whose stride collapses on a
    long message multiplies the count.
    """

    def __init__(self, f: MaskingFilter) -> None:
        self.hashes = 0
        self.hashed_bytes = 0
        self.candidates = 0
        self._f = f

    def __enter__(self) -> "_Work":
        f, work = self._f, self
        self._keyed = f._keyed  # noqa: SLF001
        real_verify = f._verify  # noqa: SLF001

        def verify(t, src, ascii_, p, cands, spans):  # type: ignore[no-untyped-def]
            work.candidates += len(cands)
            return real_verify(t, src, ascii_, p, cands, spans)

        f._keyed = _CountingKeyed(f._keyed, self)  # type: ignore[assignment]  # noqa: SLF001
        f._verify = verify  # type: ignore[method-assign]  # noqa: SLF001
        return self

    def __exit__(self, *exc: object) -> None:
        self._f._keyed = self._keyed  # noqa: SLF001
        del self._f.__dict__["_verify"]

    def __repr__(self) -> str:
        return (
            f"<work hashes={self.hashes} hashed_bytes={self.hashed_bytes} "
            f"candidates={self.candidates}>"
        )


def _window_positions(f: MaskingFilter, size: int) -> int:
    """The positions one full windowed pass over ``size`` characters visits."""
    stride = min(WINDOW, min(f._plain.wlen) - WINDOW + 1)  # noqa: SLF001
    return (size - WINDOW) // stride + 1


class _SharedPrefixes(NamedTuple):
    mf: MaskingFilter
    message: str
    hits: int  # occurrences of a remembered value
    decoys: int  # occurrences of the look-alike that is not remembered
    values: list[str]


def _plant_shared_prefixes(target: int) -> _SharedPrefixes:
    """A filter holding 2,000 distinct 40-character secrets that all share ``sk-live-``, and a
    message of about ``target`` characters -- mostly filler, with some of those secrets in it."""
    f = MaskingFilter()
    values = [f"sk-live-{secrets.token_hex(16)}" for _ in range(2000)]
    for v in values:
        f.remember(v)
    chunk = "request sk-live-notasecret payload " * 4
    parts: list[str] = []
    size = 0
    i = 0
    while size < target:
        part = chunk if i % 7 else f"{values[i % 2000]} "
        parts.append(part)
        size += len(part)
        i += 1
    hits = sum(1 for p in parts if p.startswith("sk-live-") and p is not chunk)
    decoys = sum(p.count("sk-live-notasecret") for p in parts)
    return _SharedPrefixes(f, "".join(parts), hits, decoys, values)


def test_masking_filter_linear_with_many_shared_prefixes():
    """The scan's cost grows with the message, not with the square of it, and a window hit on
    the shared prefix proposes one candidate span rather than one per remembered value."""
    done: dict[str, _Work] = {}
    for name, target in (("n", 1_000_000), ("4n", 4_000_000)):
        p = _plant_shared_prefixes(target)
        with _Work(p.mf) as work:
            out = p.mf.mask(p.message)
        done[name] = work
        assert p.hits > 100 and out.count(REDACTED) == p.hits
        assert all(v not in out for v in p.values[:50])
        assert out.count("sk-live-notasecret") == p.decoys
        # One candidate span per occurrence. Dropping the window pairing that keeps forms
        # sharing a prefix out of a single candidate pile multiplies this by the form count.
        assert work.candidates < 2 * p.hits, work

    # Quadruple the message and linear work quadruples; quadratic work would rise about 16-fold.
    assert done["4n"].hashes < 6 * done["n"].hashes, done
    assert done["4n"].hashed_bytes < 6 * done["n"].hashed_bytes, done


def test_large_clean_message_costs_one_hash_per_window_position():
    f = MaskingFilter()
    for _ in range(2000):
        f.remember("sk-live-" + secrets.token_hex(16))
    message = "the quick brown fox jumps over the lazy dog " * 25_000
    with _Work(f) as work:
        assert f.mask(message) == message
    # Nothing in the message hits a window hash, so no span is ever proposed: the whole cost is
    # one 8-byte hash per stride position, whatever the 2,000 live values look like.
    positions = _window_positions(f, len(message))
    assert work.candidates == 0
    assert positions <= work.hashes <= positions + 100
    assert work.hashed_bytes <= WINDOW * (positions + 100)


def test_shared_prefix_values_of_distinct_lengths_clean_message_stays_clean():
    f = MaskingFilter()
    for i in range(8, 2008):  # every value has a second window, so decoys fail its lookup
        f.remember("sk-live-" + "A" * i + "Z")
    message = "sk-live-" * 125_000
    with _Work(f) as work:
        assert f.mask(message) == message
    # Every position hits the first window and pays for the second; the pair then misses, so not
    # one of the 2,000 values of differing length ever becomes a candidate span to verify. Drop
    # the pairing and this is 2,000 verifications per position instead of none.
    positions = _window_positions(f, len(message))
    assert work.candidates == 0
    assert work.hashes <= 2 * positions + 100


def test_over_budget_scan_fails_closed_quickly_shared_prefix():
    f = MaskingFilter()
    for i in range(2000):
        f.remember("sk-live-" + "A" * i + "Z")
    message = "sk-live-" * 125_000
    with _Work(f) as work:
        out = f.mask(message)
    assert out == REDACTED  # the short values make every hit a pile of candidates
    # "Quickly" as a bound on work rather than on seconds: the candidate budget is what stops
    # the scan, it stops inside the first quarter of a full pass, and the byte budget is spare.
    assert _MAX_CANDIDATES <= work.candidates <= _MAX_CANDIDATES + 2000, work
    assert work.hashed_bytes < _MAX_HASHED_BYTES, work
    assert work.hashes < _window_positions(f, len(message)) // 4, work


def test_over_budget_scan_fails_closed_on_the_shared_run():
    f = MaskingFilter()
    for i in range(2000):
        f.remember("sk-live-" + "A" * i + "Z")
    chunk = "sk-live-" + "A" * 1000 + " "
    message = chunk * (1_000_000 // len(chunk))
    with _Work(f) as work:
        assert f.mask(message) == REDACTED
    assert _MAX_CANDIDATES <= work.candidates <= _MAX_CANDIDATES + 2000, work
    assert work.hashed_bytes < _MAX_HASHED_BYTES, work
    assert work.hashes < _window_positions(f, len(message)) // 4, work


def test_run_of_one_letter_against_every_length_is_bounded_and_fails_closed():
    f = MaskingFilter()
    for n in range(16, 2016):
        f.remember("A" * n)
    message = "A" * 1_000_000
    with _Work(f) as work:
        out = f.mask(message)
    assert out == REDACTED
    # Every window matches every length here, so the budgets are the only thing bounding the
    # scan. Both hold, and it gives up inside the first quarter of a full pass.
    assert work.candidates <= _MAX_CANDIDATES, work
    assert work.hashed_bytes < 2 * _MAX_HASHED_BYTES, work
    assert work.hashes < _window_positions(f, len(message)) // 4, work


def test_dense_decoys_exercise_candidate_verification_and_stay_under_budget():
    f = MaskingFilter()
    prefix = "sk-live-0123456789ab"  # 20 characters, shared by every value: both windows match
    values = [prefix + secrets.token_hex(k) for k in range(2, 22) for _ in range(5)]
    for v in values:
        f.remember(v)
    decoy = prefix + "!" * 12 + " "
    filler = "the quick brown fox jumps over the lazy dog " * 25
    pieces = []
    planted = 0
    for i in range(900):
        pieces.append(filler)
        if i % 2:
            pieces.append(decoy)
        else:
            pieces.append(values[i % len(values)] + " ")
            planted += 1
    message = "".join(pieces)
    assert len(message) > 1_000_000
    with _Work(f) as work:
        out = f.mask(message)
    # every hit has ~20 candidate lengths; confirm the scan really did that work
    assert work.candidates > 8_000, work
    assert out.count(REDACTED) == planted
    assert out.count(decoy) == 450
    # ...and that it stayed under budget: no span was refused, and verifying all of them still
    # cost under two hashes per window position, so the candidate work did not take over.
    assert work.candidates < _MAX_CANDIDATES, work
    assert work.hashes < 2 * _window_positions(f, len(message)), work


def test_short_values_cost_one_extra_scan_per_length():
    f = MaskingFilter()
    for v in ("abcd", "abcde", "abcdef", "abcdefg"):
        f.remember(v)
    message = "the quick brown fox " * 2_000
    with _Work(f) as work:
        assert f.mask(message) == message
    # Each distinct short length adds its own stride-1 scan, and the 8-character base64 forms of
    # the shortest values drop the stride of the windowed scan to 1 as well. Counting hashes
    # pins that multiplier exactly, where the wall-clock bound this replaces only reported that
    # the whole thing had finished; the message can be small for the same reason, since what is
    # being measured is a ratio and a megabyte of it buys nothing.
    passes = 1 + len(f._plain.short) + len(f._hex.short)  # noqa: SLF001
    assert passes == 5  # four short plain lengths, plus the one stride-1 windowed pass
    assert passes * len(message) * 0.99 < work.hashes < passes * len(message) * 1.01, work


def test_whole_span_hashing_has_its_own_budget():
    f = MaskingFilter()
    for k in range(20):
        f.remember("A" * (200_000 + k))  # few candidates per hit, but each verified span is huge
    message = "A" * 1_000_000
    with _Work(f) as work:
        out = f.mask(message)
    assert out == REDACTED
    # The point of the second budget: the candidate count stays far under its own limit, so only
    # a bound on bytes hashed can stop this. It does, and within one span of that bound.
    assert work.candidates < _MAX_CANDIDATES // 20, work
    assert _MAX_HASHED_BYTES - 400_000 < work.hashed_bytes < _MAX_HASHED_BYTES + 400_000, work


def test_saturation_lasts_until_the_longest_lived_refused_value_expires():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0], max_values=1)
    f.remember("holder-value", ttl_s=1000)
    f.remember("refused-long", ttl_s=200)
    f.remember("refused-short", ttl_s=100)  # a later, shorter refusal must not shorten it
    now[0] = 150
    assert f.saturated and f.mask("x") == ""
    now[0] = 201
    assert not f.saturated


@pytest.mark.parametrize("secret", ["zzzz", "Zq9kx", "sk-live-PLANTED"])
def test_mixed_case_hex_is_masked(secret):
    f = MaskingFilter()
    f.remember(secret)
    hexed = secret.encode().hex()
    mixed = "".join(c.upper() if i % 2 == 0 else c for i, c in enumerate(hexed))
    other = "".join(c.upper() if i % 3 == 0 else c for i, c in enumerate(hexed))
    for form in (mixed, other, hexed, hexed.upper()):
        assert f.mask(f"<{form}>") == f"<{REDACTED}>", form
    assert f.mask("7A7a7A7a") == ("7A7a7A7a" if secret != "zzzz" else REDACTED)


def test_hex_case_folding_keeps_other_forms_case_sensitive():
    f = MaskingFilter()
    f.remember("Zq9kxZq9kx")
    assert f.mask("zq9kxzq9kx") == "zq9kxzq9kx"  # the plain form is not case-folded
    assert f.mask("Zq9kxZq9kx") == REDACTED
    b64 = base64.b64encode(b"Zq9kxZq9kx").decode()
    assert f.mask(b64.swapcase()) == b64.swapcase()


def test_ascii_lowering_preserves_lengths_and_ignores_non_ascii():
    f = MaskingFilter()
    f.remember("zzzz")
    text = "İİİ 7A7a7A7a ÀÀ 7a7A7a7A É"  # non-ASCII letters whose lowercase has another length
    out = f.mask(text)
    assert out == f"İİİ {REDACTED} ÀÀ {REDACTED} É"


class _Probe:
    """Stands in for the filter's keyed hasher. On every hash it walks all of the filter's
    instance state (``vars(filter)``, recursively), excluding only the probe itself, and records
    which of ``runs`` it can find there."""

    def __init__(self, f: MaskingFilter, runs: list[str]) -> None:
        self.f, self.runs, self.hits, self.calls = f, runs, [], 0
        self.real = f._keyed  # noqa: SLF001

    def copy(self) -> object:
        self.calls += 1
        blob = "\n".join(_walk_text(vars(self.f), frozenset({id(self)})))
        self.hits += [r for r in self.runs if r in blob]
        return self.real.copy()


def _probed_scan(f: MaskingFilter, runs: list[str], message: str) -> tuple[str, _Probe]:
    probe = _Probe(f, runs)
    f._keyed = probe  # type: ignore[assignment]  # noqa: SLF001
    try:
        return f.mask(message), probe
    finally:
        f._keyed = probe.real  # noqa: SLF001


def _runs_of(*values: str) -> list[str]:
    runs = list(values)
    for v in values:
        runs += [v[i : i + 5] for i in range(len(v) - 4)]
    return runs


def test_scan_state_holds_no_plaintext_while_scanning():
    value = "Zq9kx" + secrets.token_hex(4)
    short = "Wp3zq"
    f = MaskingFilter()
    f.remember(value)
    f.remember(short)
    out, probe = _probed_scan(f, _runs_of(value, short), f"x {value} y {short} z " + "filler " * 20)
    assert out.count(REDACTED) == 2
    assert probe.calls > 30 and probe.hits == []


def test_the_probe_would_see_text_retained_on_the_instance(monkeypatch):
    # The mutation this guards against: keeping the scanned text on the instance for the
    # duration of a scan. The probe must catch it, or the test above proves nothing.
    value = "Zq9kx" + secrets.token_hex(4)
    f = MaskingFilter()
    f.remember(value)
    original = MaskingFilter._spans  # noqa: SLF001

    def leaky(self, text, regions=None):  # type: ignore[no-untyped-def]
        self._active_text = text
        try:
            return original(self, text, regions)
        finally:
            del self._active_text

    monkeypatch.setattr(MaskingFilter, "_spans", leaky)
    _, probe = _probed_scan(f, _runs_of(value), f"x {value} y")
    assert value in probe.hits


def test_hash_collision_of_two_windows_cannot_hide_a_secret():
    # "ABCDEFGH" and this 4-character string have the same Python str hash (same bytes in their
    # internal buffers on little-endian CPython). Digests must come from the keyed hash only.
    secret = "\u4241\u4443\u4645\u4847"
    f = MaskingFilter()
    f.remember(secret)
    assert f.mask("ABCDEFGH" + secret) == "ABCDEFGH" + REDACTED
    assert f.mask(secret + "ABCDEFGH") == REDACTED + "ABCDEFGH"
    assert f.mask(f"ABCDEFGH{secret}ABCDEFGH{secret}") == f"ABCDEFGH{REDACTED}ABCDEFGH{REDACTED}"


@pytest.mark.parametrize(
    "value",
    ["abcd", "abcde", "abcdef", "Zq9kxZq9", "sk-live-PLANTED", "ñandú-7!", "????", ">>>>>>>>"],
)
def test_unpadded_base64_forms_are_masked_everywhere(value):
    f = MaskingFilter()
    f.remember(value)
    raw = value.encode()
    forms = {
        base64.b64encode(raw).decode().rstrip("="),
        base64.urlsafe_b64encode(raw).decode().rstrip("="),
    }
    for form in forms:
        assert f.mask(form) == REDACTED  # the whole message
        assert f.mask(f"{form} tail") == f"{REDACTED} tail"  # at the start
        assert f.mask(f"head {form}") == f"head {REDACTED}"  # at the end
        assert f.mask(f"x{form}y") == f"x{REDACTED}y"  # inside a longer token
        rec = make_record("tok=%s", (form,))
        f.filter(rec)
        assert form not in rec.getMessage()
        rec = make_record(f"one {form} two")
        f.filter(rec)
        assert form not in rec.getMessage()


def test_unpadded_form_from_the_review_input():
    f = MaskingFilter()
    f.remember("abcd")
    assert f.mask("YWJjZA") == REDACTED
    assert f.mask("YWJjZA==") == REDACTED
    rec = make_record("%s|%s", ("YWJjZA", "YWJjZA=="))
    f.filter(rec)
    assert "YWJjZA" not in rec.getMessage()


@pytest.mark.parametrize("seed", range(40))
def test_scoped_second_pass_agrees_with_a_full_rescan(seed):
    import random
    import re

    rng = random.Random(seed)
    alphabet = "[secrt]ab"
    values = {
        "".join(rng.choice(alphabet) for _ in range(rng.randint(4, 11)))
        for _ in range(rng.randint(1, 4))
    }
    values |= {f"a{REDACTED}b", f"[{REDACTED}"[:6]}
    if seed % 4 == 0:
        values.add("ecre")  # inside the marker itself: every replacement is empty
    f = MaskingFilter()
    for v in values:
        f.remember(v)
    live = sorted((v for v in values if len(v) >= 4), key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(v) for v in live))
    marker = "" if any(v in REDACTED for v in live) else REDACTED

    def reference(text: str) -> str:
        for _ in range(3):
            spans = [m.span() for v in live for m in re.finditer(f"(?=({re.escape(v)}))", text)]
            if not spans:
                return text
            merged: list[list[int]] = []
            for a, b in sorted(
                (m.start(1), m.end(1))
                for v in live
                for m in re.finditer(f"(?=({re.escape(v)}))", text)
            ):
                if merged and a <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], b)
                else:
                    merged.append([a, b])
            out, last = [], 0
            for a, b in merged:
                out += [text[last:a], marker]
                last = b
            out.append(text[last:])
            text = "".join(out)
        return marker if pattern.search(text) else text

    for _ in range(25):
        n = rng.randint(0, 40)
        text = "".join(rng.choice(alphabet + "x") for _ in range(n))
        for v in rng.sample(sorted(values), k=min(2, len(values))):
            i = rng.randint(0, len(text))
            text = text[:i] + v + text[i:]
        assert f.mask(text) == reference(text), (text, values)


def test_unpadded_standard_and_url_alphabets_differ_for_these_values():
    # guards the parametrised test above: both alphabets must be exercised
    raw = b"????"
    assert base64.b64encode(raw) != base64.urlsafe_b64encode(raw)


def test_second_pass_region_covers_the_whole_replacement():
    f = MaskingFilter()
    f.remember("abcdefgh")
    f.remember(f"{REDACTED}ZZZZ")  # starts exactly at the replacement and runs past it
    assert f.mask("abcdefghZZZZ") == REDACTED
    assert f.mask("QQ abcdefghZZZZ QQ") == f"QQ {REDACTED} QQ"


def test_second_pass_region_reaches_past_the_marker_for_short_forms():
    f = MaskingFilter()
    f.remember("abcd")  # short forms keep the reach small (the longest form is its 8-character hex)
    f.remember("t]ZZ")  # starts inside the marker and ends past it
    assert f.mask("abcdZZ") == "[secre" + REDACTED


def test_long_non_hex_runs_do_not_make_hex_scanning_quadratic():
    """A regression tripwire, not a spec. The hex pass finds maximal hex-digit runs in one linear
    pass and compares each run's length against the shortest live hex form. A regex of the form
    [0-9a-f]{2000,} would instead rescan the suffix of every run, costing O(run length) per start
    position -- and that cost is inside the regex engine, where no hash count can see it.

    So this is the one scan here still measured in seconds, and it is measured as a *ratio*
    between two messages of the same size whose runs differ 16-fold in length. The run-finding is
    the only thing that differs between them: a linear pass scores about 1, the bounded-repetition
    regex about 7. An absolute bound is what fails on a loaded shared runner; a ratio of two
    measurements taken in the same test on the same box does not.
    """

    def scan(run_length: int) -> tuple[float, int]:
        f = MaskingFilter()
        for i in range(2000):
            f.remember(f"sk-live-{i:04d}" + "Z" * 988)  # every hex form is 2,000 characters
        unit = "a" * run_length + "!"  # one short of the shortest form, so every run is skipped
        message = unit * (2_000_000 // len(unit))
        assert len(message) == 2_000_000
        with _Work(f) as work:
            assert f.mask(message) == message
        best = float("inf")
        for _ in range(3):  # best of three: the shortest run is the one least interrupted
            start = time.perf_counter()
            assert f.mask(message) == message
            best = min(best, time.perf_counter() - start)
        return best, work.hashed_bytes

    long_runs, long_bytes = scan(1999)  # 1,000 runs of 1,999 hex digits
    short_runs, short_bytes = scan(124)  # 16,000 runs of 124, the same 2 MB in total
    # Neither message reaches the hex scan: every run is too short for the shortest hex form, so
    # only the plain pass hashes and it hashes the same amount in both. Nothing but the cost of
    # finding the runs is left to separate the two timings.
    assert long_bytes == short_bytes
    assert long_runs < 3 * short_runs, f"{long_runs:.3f}s against {short_runs:.3f}s"


def test_hex_runs_at_the_shortest_length_are_still_scanned():
    f = MaskingFilter()
    f.remember("abcz")  # hex form "6162637a", 8 characters, with a letter digit to upper-case
    assert f.mask("6162637a") == REDACTED
    assert f.mask("6162637A") == REDACTED  # uppercase hex
    assert f.mask("x6162637Ax") == f"x{REDACTED}x"
    assert f.mask("6162637a-6162637A") == f"{REDACTED}-{REDACTED}"
    assert f.mask("616263") == "616263"  # a run shorter than the form is skipped
    assert f.mask("6162637") == "6162637"  # one digit short


# ---- hold: a pin that does not expire while a request lives ---------------------------------


def test_a_held_value_stays_masked_past_the_ttl_and_lingers_after_release():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0])
    value = "sk-live-" + secrets.token_hex(12)
    with f.hold(value, linger_s=50):
        now[0] = 10_000  # far past the default ttl
        assert value not in f.mask(f"x {value} y") and f.entry_count == 1
        now[0] = 20_000
        assert value not in f.mask(value)
    assert value not in f.mask(value)  # lingers: error handling runs after the block
    now[0] = 20_049
    assert value not in f.mask(value)
    now[0] = 20_051
    assert f.mask(value) == value and f.entry_count == 0


def test_a_remembered_value_without_a_hold_still_expires():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0])
    f.remember(PLANTED, ttl_s=5)
    now[0] = 6
    assert f.mask(PLANTED) == PLANTED


def test_overlapping_holds_are_counted_and_the_last_release_unpins():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0])
    first, second = f.hold(PLANTED, linger_s=5), f.hold(PLANTED, linger_s=5)
    first.__enter__()
    second.__enter__()
    now[0] = 1_000
    first.__exit__(None, None, None)  # the shorter request finishes; the longer one still runs
    now[0] = 2_000
    assert PLANTED not in f.mask(PLANTED)
    second.__exit__(None, None, None)
    now[0] = 2_006
    assert f.mask(PLANTED) == PLANTED and f.entry_count == 0


def test_a_hold_released_by_an_exception_still_unpins():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0])
    with pytest.raises(RuntimeError), f.hold(PLANTED, linger_s=5):
        raise RuntimeError("boom")
    now[0] = 6
    assert f.mask(PLANTED) == PLANTED


def test_a_hold_refused_at_the_cap_fails_closed_while_open():
    now = [0.0]
    f = MaskingFilter(clock=lambda: now[0], max_values=1)
    f.remember("first-value-1234")
    with f.hold("second-value-5678", linger_s=5):
        now[0] = 100_000  # the first value has long expired; the refused hold is still open
        assert f.saturated and f.mask("anything at all") == ""
    now[0] = 100_004
    assert f.saturated
    now[0] = 100_006
    assert not f.saturated


def test_hold_rejects_short_values_and_bad_linger():
    f = MaskingFilter()
    with pytest.raises(ValueError), f.hold("abc"):
        pass
    with pytest.raises(ValueError), f.hold(PLANTED, linger_s=0):
        pass


def test_a_hold_keeps_no_plaintext():
    value = "sk-live-" + secrets.token_hex(12)
    f = MaskingFilter(clock=lambda: 0.0)
    with f.hold(value):
        blob = "\n".join(_walk_text(f))
        assert value not in blob
        assert all(form not in blob for form in _forms_of(value) | {value.encode().hex()})


def test_an_open_hold_keeps_no_plaintext_in_its_frame_or_arguments():
    value = "sk-live-" + secrets.token_hex(12)
    forms = _forms_of(value) | {value.encode().hex()}
    f = MaskingFilter(clock=lambda: 0.0)
    hold = f.hold(value)
    hold.__enter__()
    try:
        # Everything reachable from the object that is alive while the block is open.
        blob = "\n".join(_walk_text(vars(hold)))
        assert blob and all(form not in blob for form in forms)
        assert value not in repr(vars(hold))
        gen = getattr(hold, "gen", None)  # a generator-based hold would keep it in its frame
        if gen is not None:
            assert value not in repr(gen.gi_frame.f_locals)
            assert value not in repr(getattr(hold, "args", ()))
    finally:
        hold.__exit__(None, None, None)
