# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Log masking: a filter that hides every secret value the process has handled (ADR 0016, 9).

The filter retains no plaintext of a remembered value, not even a prefix, in its instance state or
its indexes. For each remembered value it indexes the plain and base64 forms (case-sensitive) and
the lowercase hex form (matched case-insensitively, over a lowered copy of each maximal hex-digit
run, ``A``-``Z`` only, so lengths are unchanged) by keyed hash only: BLAKE2b with a per-process
random key that is never persisted. A scan keeps no cache and stores nothing derived from the text
on the instance (only two integer work-budget counters): every comparison is made on keyed
digests. The scan does use temporary buffers (the field being scanned, its encoded copy, the
lowered copy of each hex-digit run, and window slices) as local variables of the scanning call;
they hold the message's own text, which may contain a secret, and are dropped when the call
returns.

A form of ``WINDOW`` (8) characters or more is indexed by the hash of the whole form, the hash of
its last window, and, for each offset ``o`` below the stride, the hash of ``form[o:o + 8]`` (paired
with the hash of the next window when the form has one, so forms that merely share a vendor prefix
do not become candidates together). A scan hashes the message at positions 0, S, 2S, ... only; the
stride ``S`` is ``min(8, shortest windowed form - 7)``, so every occurrence covers an aligned
position. A window hit proposes candidate spans, each confirmed by the hash of its last window and
then of the whole span. A form shorter than 8 characters (a plain value of 4 to 7) goes in an
exact-length index and is scanned at stride 1, once per distinct such length.

Cost: linear in the message length, times one for the windowed forms plus one per distinct short
length (and a windowed form of 8 to 14 characters lowers the stride, up to scanning every
position), doubled when hex forms are live. Each window hit adds, per form that shares its first
16 characters at that offset, the hash of one 8-character window; ADR 0016 point 9 names that
multiplied cost for secrets that share a long prefix, and it is bounded here by a per-scan work
budget, not removed.

At most ``max_values`` values are held, and the cap is checked before anything is indexed. A value
that arrives at the cap is refused and the filter fails closed: every masked field becomes the
empty string until that value's ttl would have passed (only its expiry time is kept, never the
value; the marker could itself be the refused value). A scan that exceeds its work budget
(candidate verifications, bytes hashed) also fails closed for that field, with the marker.
Entries expire after their ttl and are swept on every ``remember``, ``mask`` and ``entry_count``;
there is no background timer, so an idle filter keeps expired indexes until its next call.

``hold(value)`` is the other way in: a reference-counted pin with no expiry while any hold is
open, for a value that must stay masked for as long as a request lives, whatever the ttl. When the
last hold on a value closes, the value lingers for ``linger_s`` (so log lines written after the
request, such as error handling, are still masked) and then expires like any other. It keeps
nothing but keyed hashes, exactly as ``remember`` does. A hold refused at the cap fails the
filter closed for as long as it is open.
"""

import base64
import hashlib
import heapq
import logging
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from itertools import count

from oaf_kernel.redaction import REDACTED

WINDOW = 8
MIN_LENGTH = 4
DEFAULT_TTL_S = 300
DEFAULT_MAX_VALUES = 10_000
_MAX_PASSES = 3
_MAX_CANDIDATES = 40_000  # candidate verifications per scan
_MAX_HASHED_BYTES = 4 * 1024 * 1024  # bytes of whole-span hashing per scan


@dataclass(slots=True)
class _FormRef:
    length: int
    full: bytes
    tail: bytes | None  # hash of the last window; None for a short form
    w1: tuple[tuple[bytes, int], ...]  # (window hash, offset): forms with no second window
    w2: tuple[tuple[bytes, bytes, int], ...]  # (window hash, next window hash, offset)


class _OverBudget(Exception):
    """A scan exceeded its work budget."""


def _forms_of(value: str) -> set[str]:
    """The case-sensitive forms: plain, and base64 and base64url with and without padding."""
    raw = value.encode()
    std, url = base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode()
    return {value, std, url, std.rstrip("="), url.rstrip("=")}


def _hex_of(value: str) -> str:
    return value.encode().hex()


_HEX_RUN = re.compile(r"[0-9a-fA-F]+")  # maximal runs, found in one linear pass


_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


class _Tables:
    """The keyed-hash index of one family of forms."""

    def __init__(self) -> None:
        self.full: dict[tuple[int, bytes], int] = {}  # (length, hash) of every indexed form
        self.tails: dict[int, dict[bytes, int]] = {}  # length -> last-window hashes
        self.w1: dict[bytes, dict[tuple[int, int], int]] = {}  # window hash -> {(offset, length)}
        self.w2: dict[tuple[bytes, bytes], dict[tuple[int, int], int]] = {}  # (window, next)
        self.w2first: dict[bytes, int] = {}  # window hashes that start a w2 key
        self.wlen: dict[int, int] = {}  # windowed form length -> live forms
        self.short: dict[int, dict[bytes, int]] = {}  # short length -> form hashes

    def empty(self) -> bool:
        return not (self.full or self.tails or self.w1 or self.w2 or self.w2first)


@dataclass(slots=True)
class _Value:
    expires: float
    pins: int
    forms: tuple[tuple[_Tables, _FormRef], ...]


def _inc[K](table: dict[K, int], key: K) -> None:
    table[key] = table.get(key, 0) + 1


def _dec_flat[K](table: dict[K, int], key: K) -> None:
    table[key] -= 1
    if table[key] == 0:
        del table[key]


def _dec[K, J](outer: dict[K, dict[J, int]], key: K, inner: J) -> None:
    _dec_flat(outer[key], inner)
    if not outer[key]:
        del outer[key]


class _Hold:
    """The open end of ``MaskingFilter.hold``: a pin on one value, known by its keyed hash only."""

    def __init__(self, owner: "MaskingFilter", key: bytes, refused: bool, linger_s: int) -> None:
        self._owner, self._key, self._linger = owner, key, linger_s
        self._refused = refused  # refused at the cap: the filter fails closed while open

    def __enter__(self) -> None:
        owner = self._owner
        with owner._lock:
            entry = owner._values.get(self._key)
            if entry is None:
                self._refused = True  # swept before it was pinned: fail closed, never unmasked
            if self._refused:
                owner._refused_holds += 1
            else:
                assert entry is not None
                entry.pins += 1

    def __exit__(self, *exc: object) -> None:
        owner = self._owner
        with owner._lock:
            now = owner._clock()
            if self._refused:
                owner._refused_holds -= 1
                owner._refused_until = max(owner._refused_until, now + self._linger)
                return
            entry = owner._values[self._key]  # a pinned value is never swept
            entry.pins -= 1
            if entry.pins == 0:
                entry.expires = max(entry.expires, now + self._linger)
                owner._push(entry.expires, self._key)


class MaskingFilter(logging.Filter):
    """Masks remembered values, in plain, base64 and hex form, in ``msg``, ``args``, ``exc_info``
    and ``stack_info``.

    Attach it to every handler. A record is never dropped; its formatted message replaces ``msg``
    (and ``args`` becomes ``None``), and the traceback is formatted, masked and kept in
    ``exc_text`` with ``exc_info`` cleared, so no later formatter can print the original.
    """

    def __init__(
        self,
        clock: Callable[[], float] = time.monotonic,
        max_values: int = DEFAULT_MAX_VALUES,
    ) -> None:
        super().__init__()
        if max_values < 1:
            raise ValueError("max_values must be at least 1")
        self._key = os.urandom(32)
        self._keyed = hashlib.blake2b(key=self._key, digest_size=16)
        self._clock = clock
        self._max_values = max_values
        self._refused_until = float("-inf")  # latest expiry of a value refused at the cap
        self._refused_holds = 0  # open holds that were refused at the cap
        self._candidates_left = 0
        self._bytes_left = 0
        self._lock = threading.Lock()
        self._values: dict[bytes, _Value] = {}
        self._heap: list[tuple[float, int, bytes]] = []  # (expires, seq, value key); lazily stale
        self._seq = count()
        self._plain = _Tables()  # plain, base64 and base64url forms
        self._hex = _Tables()  # lowercase hex form

    @property
    def entry_count(self) -> int:
        """Live remembered values (expired entries are swept first)."""
        with self._lock:
            self._sweep(self._clock())
            return len(self._values)

    @property
    def saturated(self) -> bool:
        """True while a value refused at the cap could still be live; masking fails closed."""
        with self._lock:
            return self._refused_holds > 0 or self._clock() < self._refused_until

    def _digest(self, data: bytes) -> bytes:
        hasher = self._keyed.copy()  # the key block is compressed once, in __init__
        hasher.update(data)
        return hasher.digest()

    def _h(self, text: str) -> bytes:
        return self._digest(text.encode())

    def remember(self, value: str, ttl_s: int = DEFAULT_TTL_S) -> None:
        """Mask ``value`` and its base64 and hex forms for the next ``ttl_s`` seconds.

        Raises ``ValueError`` for a value under 4 characters (the message never contains it):
        such a span would mask ordinary text, and the caller must not rely on it being hidden.
        At ``max_values`` live values a new value is refused and ``saturated`` becomes true.
        """
        if ttl_s <= 0:
            raise ValueError("ttl_s must be positive")
        if len(value) < MIN_LENGTH:
            raise ValueError(f"a remembered value must be at least {MIN_LENGTH} characters")
        with self._lock:
            now = self._clock()
            self._sweep(now)
            key = self._h(value)
            expires = now + ttl_s
            held = self._values.get(key)
            if held is not None:
                held.expires = max(held.expires, expires)
                self._push(held.expires, key)
                return
            if len(self._values) >= self._max_values:
                # Never index past the cap and never drop a live value: fail closed instead.
                self._refused_until = max(self._refused_until, expires)
                return
            self._add(key, value, expires)

    def _add(self, key: bytes, value: str, expires: float) -> _Value:
        forms = tuple(
            [(self._plain, self._index(self._plain, f)) for f in sorted(_forms_of(value))]
            + [(self._hex, self._index(self._hex, _hex_of(value)))]
        )
        entry = self._values[key] = _Value(expires, 0, forms)
        self._push(expires, key)
        return entry

    def hold(self, value: str, linger_s: int = DEFAULT_TTL_S) -> "_Hold":
        """Keep ``value`` masked, with no expiry, for as long as the returned block is open.

        Holds are counted per value, so overlapping requests that carry the same value each keep
        it pinned and the last to finish releases it. After the last release it lingers for
        ``linger_s`` seconds. Raises ``ValueError`` for a value under 4 characters. The value is
        indexed here and not kept: the returned object holds its keyed hash only.
        """
        if linger_s <= 0:
            raise ValueError("linger_s must be positive")
        if len(value) < MIN_LENGTH:
            raise ValueError(f"a held value must be at least {MIN_LENGTH} characters")
        key = self._h(value)
        with self._lock:
            now = self._clock()
            self._sweep(now)
            entry = self._values.get(key)
            refused = entry is None and len(self._values) >= self._max_values
            if entry is not None:
                entry.expires = max(entry.expires, now + linger_s)
                self._push(entry.expires, key)
            elif not refused:
                self._add(key, value, now + linger_s)
        return _Hold(self, key, refused, linger_s)

    def _push(self, expires: float, key: bytes) -> None:
        heapq.heappush(self._heap, (expires, next(self._seq), key))
        if len(self._heap) > 4 * len(self._values) + 64:  # refreshes leave stale items behind
            self._heap = [(v.expires, next(self._seq), k) for k, v in self._values.items()]
            heapq.heapify(self._heap)

    def _index(self, t: _Tables, form: str) -> _FormRef:
        length, full = len(form), self._h(form)
        _inc(t.full, (length, full))
        if length < WINDOW:
            _inc(t.short.setdefault(length, {}), full)
            return _FormRef(length, full, None, (), ())
        tail = self._h(form[length - WINDOW :])
        _inc(t.tails.setdefault(length, {}), tail)
        _inc(t.wlen, length)
        w1: list[tuple[bytes, int]] = []
        w2: list[tuple[bytes, bytes, int]] = []
        for o in range(min(WINDOW, length - WINDOW + 1)):
            first = self._h(form[o : o + WINDOW])
            if o + 2 * WINDOW <= length:
                second = self._h(form[o + WINDOW : o + 2 * WINDOW])
                w2.append((first, second, o))
                _inc(t.w2.setdefault((first, second), {}), (o, length))
                _inc(t.w2first, first)
            else:
                w1.append((first, o))
                _inc(t.w1.setdefault(first, {}), (o, length))
        return _FormRef(length, full, tail, tuple(w1), tuple(w2))

    def _drop(self, key: bytes) -> None:
        for t, ref in self._values.pop(key).forms:
            length = ref.length
            _dec_flat(t.full, (length, ref.full))
            if ref.tail is None:
                _dec(t.short, length, ref.full)
                continue
            _dec(t.tails, length, ref.tail)
            _dec_flat(t.wlen, length)
            for first, o in ref.w1:
                _dec(t.w1, first, (o, length))
            for first, second, o in ref.w2:
                _dec(t.w2, (first, second), (o, length))
                t.w2first[first] -= 1
                if t.w2first[first] == 0:
                    del t.w2first[first]

    def _sweep(self, now: float) -> None:
        while self._heap and self._heap[0][0] <= now:
            expires, _, key = heapq.heappop(self._heap)
            held = self._values.get(key)
            if held is not None and held.pins == 0 and held.expires == expires:
                self._drop(key)

    def _reach(self) -> int:
        """The length of the longest live form."""
        lengths = [*self._plain.wlen, *self._plain.short, *self._hex.wlen, *self._hex.short]
        return max(lengths, default=1)

    def _spans(
        self, text: str, regions: list[tuple[int, int]] | None = None
    ) -> list[tuple[int, int]]:
        """Merged ``(start, end)`` spans of every live remembered form in ``text`` (or, with
        ``regions``, in those ``(start, end)`` slices of it; a form inside a slice is found).

        Raises ``_OverBudget`` when the scan would exceed its work budget.
        """
        self._candidates_left = _MAX_CANDIDATES
        self._bytes_left = _MAX_HASHED_BYTES
        spans: list[tuple[int, int]] = []
        for begin, end in regions if regions is not None else [(0, len(text))]:
            part = text if (begin, end) == (0, len(text)) else text[begin:end]
            found: list[tuple[int, int]] = []
            self._scan(self._plain, part, found)
            if self._hex.wlen:
                # A hex form is only hex digits, so it lies inside one maximal run of them.
                shortest = min(self._hex.wlen)
                for run in _HEX_RUN.finditer(part):
                    if run.end() - run.start() < shortest:
                        continue
                    inner: list[tuple[int, int]] = []
                    self._scan(self._hex, run.group().translate(_ASCII_LOWER), inner)
                    found.extend((a + run.start(), b + run.start()) for a, b in inner)
            spans.extend((a + begin, b + begin) for a, b in found)
        merged: list[tuple[int, int]] = []
        for start, end in sorted(spans):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        return merged

    def _scan(self, t: _Tables, text: str, spans: list[tuple[int, int]]) -> None:
        n = len(text)
        ascii_ = text.isascii()  # then windows are sliced from bytes, with no per-window encode
        src: bytes | str = text.encode() if ascii_ else text
        digest = self._digest
        if t.wlen:
            stride = min(WINDOW, min(t.wlen) - WINDOW + 1)
            w1, w2, w2first = t.w1, t.w2, t.w2first
            fresh = self._keyed.copy  # the hot loop hashes inline: this is the per-window cost
            for p in range(0, n - WINDOW + 1, stride):
                window = src[p : p + WINDOW]
                hasher = fresh()
                hasher.update(window if ascii_ else window.encode())  # type: ignore[arg-type,union-attr]
                first = hasher.digest()
                cands = w1.get(first)
                if cands:
                    self._verify(t, src, ascii_, p, cands, spans)
                if first in w2first and p + 2 * WINDOW <= n:
                    nxt = src[p + WINDOW : p + 2 * WINDOW]
                    cands = w2.get((first, digest(nxt if ascii_ else nxt.encode())))  # type: ignore[arg-type,union-attr]
                    if cands:
                        self._verify(t, src, ascii_, p, cands, spans)
        for width, table in t.short.items():
            for i in range(n - width + 1):
                piece = src[i : i + width]
                if digest(piece if ascii_ else piece.encode()) in table:  # type: ignore[arg-type,union-attr]
                    spans.append((i, i + width))

    def _verify(
        self,
        t: _Tables,
        src: bytes | str,
        ascii_: bool,
        p: int,
        cands: dict[tuple[int, int], int],
        spans: list[tuple[int, int]],
    ) -> None:
        n = len(src)
        digest = self._digest
        for offset, length in cands:
            self._candidates_left -= 1
            if self._candidates_left < 0:
                raise _OverBudget
            start = p - offset
            end = start + length
            if start < 0 or end > n:
                continue
            tail = src[end - WINDOW : end]
            if digest(tail if ascii_ else tail.encode()) not in t.tails[length]:  # type: ignore[arg-type,union-attr]
                continue
            self._bytes_left -= length
            if self._bytes_left < 0:
                raise _OverBudget
            whole = src[start:end]
            if (length, digest(whole if ascii_ else whole.encode())) in t.full:  # type: ignore[arg-type,union-attr]
                spans.append((start, end))

    def _regions_around(self, points: list[int], width: int, size: int) -> list[tuple[int, int]]:
        """Slices of the text that could hold a form made new by replacing the text at each point
        with ``width`` characters: a form no longer than ``_reach()`` that touches the
        replacement (or, for an empty one, the join) lies within ``reach - 1`` of it."""
        reach = self._reach() - 1
        regions: list[tuple[int, int]] = []
        for point in points:
            begin, end = max(0, point - reach), min(size, point + width + reach)
            if regions and begin <= regions[-1][1]:
                regions[-1] = (regions[-1][0], max(regions[-1][1], end))
            else:
                regions.append((begin, end))
        return regions

    def _marker(self) -> str:
        """The replacement text: the marker, or nothing if a remembered form occurs in it."""
        return "" if self._spans(REDACTED) else REDACTED

    def mask(self, text: str) -> str:
        """``text`` with every live remembered form replaced by ``[secret]``.

        Masking repeats until no match is left, at most three passes, because a replacement can
        join its neighbours into a remembered value. If one is still there after that, the whole
        field is replaced. Whenever the whole field is replaced (that, or a scan over its work
        budget) it becomes the marker; a saturated filter returns the empty string. If a
        remembered form occurs in the marker itself, every replacement is the empty string.
        """
        with self._lock:
            now = self._clock()
            self._sweep(now)
            try:
                marker = self._marker()
                if self._refused_holds > 0 or now < self._refused_until:
                    return ""  # the marker could itself be a refused value
                if not self._values:
                    return text
                current = text
                regions: list[tuple[int, int]] | None = None
                for _ in range(_MAX_PASSES):
                    spans = self._spans(current, regions)
                    if not spans:
                        return current
                    out: list[str] = []
                    points: list[int] = []
                    last = pos = 0
                    for start, end in spans:
                        out.append(current[last:start])
                        pos += start - last
                        points.append(pos)
                        out.append(marker)
                        pos += len(marker)
                        last = end
                    out.append(current[last:])
                    current = "".join(out)
                    regions = self._regions_around(points, len(marker), len(current))
                return marker if self._spans(current, regions) else current
            except _OverBudget:
                return self._marker()

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except (TypeError, ValueError, KeyError):
            # A malformed format string: mask what is there rather than raise from a log call.
            message = f"{record.msg} {record.args}" if record.args else str(record.msg)
        record.msg = self.mask(message)
        record.args = None
        if record.exc_info and record.exc_info[0] is not None:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        record.exc_info = None
        if record.exc_text:
            record.exc_text = self.mask(record.exc_text)
        if record.stack_info:
            record.stack_info = self.mask(record.stack_info)
        return True
