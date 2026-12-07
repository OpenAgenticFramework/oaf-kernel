# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Evaluation in killable worker processes (ADR 0003's fallback, chosen by oaf-kernel#34).

An in-process evaluator cannot be stopped mid-call, and the implementation's iteration budget alone
lets some expressions run for half a second, so every evaluation runs in a worker process that is
killed (SIGKILL) at the wall-clock bound and replaced. A pool keeps **4** workers per calling
process.

- **The clock counts evaluation only** (oaf-kernel#34 ruling 2): it starts when the worker says it
  holds the scope, after the transfer and the conversion into the evaluator. It is enforced twice:
  the worker arms its own timer (``setitimer``; SIGALRM's default action ends the process) when
  evaluation starts, so a slow caller cannot let an expression overrun, and the caller kills the
  worker at the same deadline plus ``PARENT_GRACE_S`` and discards any answer it reads after that.
  The worker's timer is what bounds the evaluation; the caller's deadline bounds only how long the
  caller waits for an answer the worker has already finished, which is why the grace is not zero
  (oaf-kernel#251): a caller descheduled past the deadline would otherwise throw away a correct
  answer, and a busy host would read as an expensive expression.
- **Every overrun of the clock reports the clock** — ``max_wall_ms``, never ``max_cost``, which
  names the iteration budget alone (oaf-kernel#251). The three ways it can happen (the worker's own
  timer, no answer by the deadline, an answer read past it) are one node error and one message, and
  are told apart in the log, because only the third discarded a successful evaluation.
- **Memory.** Before each evaluation the worker lowers its address-space limit (``RLIMIT_AS``) to
  what it uses now plus a headroom sized from the string and list bounds, so building an oversized
  intermediate ends the evaluation (``expression.limit_exceeded``) instead of the machine's memory.
  Linux enforces this; macOS does not, and there the wall clock still bounds the evaluation.
- **A worker loads a scope once.** The parent sends the scope's bytes with a digest; a worker that
  already holds that digest is sent the digest alone, so several expressions over one item convert
  it once. Reuse is by content, never by object identity, so a scope changed in place is resent.
- **A worker is a separate program** (``python -I -m oaf_kernel.expressions.worker``) started
  with an empty environment: it inherits no secret, no open file and none of the caller's
  threads. It sends its answers as JSON, so the caller never unpickles anything a worker wrote.
"""

from __future__ import annotations

import atexit
import hashlib
import json
import logging
import os
import pickle
import select
import signal
import struct
import subprocess
import sys
import threading
import time
from typing import IO, Any

from oaf_kernel.expressions.bounds import MEMORY_BOUND, WALL_BOUND, limit_exceeded
from oaf_kernel.expressions.models import Bounds, ExpressionError, Problem, Value

_log = logging.getLogger(__name__)

POOL_SIZE = 4
START_TIMEOUT_S = 60.0
LOAD_TIMEOUT_S = 10.0  # transfer and conversion of a scope (a 10 MB item takes ~0.12 s)
ACQUIRE_TIMEOUT_S = 60.0
# How long past the deadline the caller still accepts an answer. It cannot lengthen an evaluation
# — the worker's own timer ends that at max_wall_ms — so it only decides whether an answer the
# worker finished on time survives the caller being descheduled (oaf-kernel#251). At 0.0 ordinary
# contention failed correct evaluations.
PARENT_GRACE_S = 0.5
MEMORY_HEADROOM_FIXED = 512 * 1024**2


def memory_headroom(bounds: Bounds) -> int:
    """Address space an evaluation may add on top of the loaded scope."""
    return MEMORY_HEADROOM_FIXED + 16 * bounds.max_string_bytes + 8192 * bounds.max_list_elements


_HEADER = struct.Struct(">Q")


class _Timeout(Exception):
    pass


class _Died(Exception):
    pass


def _child_env() -> dict[str, str]:
    return {"PYTHONHASHSEED": "0", "PATH": os.defpath}


def _write_frame(stream: IO[bytes], payload: bytes) -> None:
    stream.write(_HEADER.pack(len(payload)) + payload)
    stream.flush()


class _Worker:
    def __init__(self) -> None:
        self.digest: str | None = None
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-m", "oaf_kernel.expressions.worker"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_child_env(),
            bufsize=0,
            close_fds=True,
        )
        self._buf = b""
        try:
            ready = self.read(time.monotonic() + START_TIMEOUT_S)
        except (_Timeout, _Died):
            self.kill()
            raise RuntimeError("the expression worker did not start") from None
        if ready.get("s") != "ready":
            self.kill()
            raise RuntimeError("the expression worker did not start")

    def write(self, message: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        try:
            _write_frame(self.proc.stdin, pickle.dumps(message, protocol=pickle.HIGHEST_PROTOCOL))
        except (BrokenPipeError, OSError):
            raise _Died() from None

    def read(self, deadline: float) -> dict[str, Any]:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        need: int | None = None
        while True:
            if need is None and len(self._buf) >= _HEADER.size:
                (need,) = _HEADER.unpack(self._buf[: _HEADER.size])
            if need is not None and len(self._buf) >= _HEADER.size + need:
                body = self._buf[_HEADER.size : _HEADER.size + need]
                self._buf = self._buf[_HEADER.size + need :]
                answer: dict[str, Any] = json.loads(body)
                return answer
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _Timeout()
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise _Timeout()
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                raise _Died()
            self._buf += chunk

    def kill(self) -> None:
        try:
            self.proc.kill()
        except OSError:
            pass
        self.proc.wait()
        for stream in (self.proc.stdin, self.proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    def close(self) -> None:
        try:
            assert self.proc.stdin is not None
            self.proc.stdin.close()
            self.proc.wait(timeout=2)
        except Exception:
            pass
        self.kill()


def scope_payload(data: dict[str, Any]) -> tuple[bytes, str]:
    """The scope as sent to a worker, and the digest a worker holding it is known by."""
    payload = pickle.dumps(data, protocol=pickle.HIGHEST_PROTOCOL)
    return payload, hashlib.blake2b(payload, digest_size=16).hexdigest()


class WorkerPool:
    """``size`` worker processes, started on first use and replaced after a kill."""

    def __init__(self, size: int = POOL_SIZE) -> None:
        self.size = size
        self._cond = threading.Condition()
        self._idle: list[_Worker] = []
        self._live = 0
        self._closed = False
        self.kills = 0

    def _acquire(self, digest: str) -> _Worker:
        deadline = time.monotonic() + ACQUIRE_TIMEOUT_S
        with self._cond:
            while True:
                if self._closed:
                    raise RuntimeError("the expression worker pool is closed")
                if self._idle:
                    for i, w in enumerate(self._idle):
                        if w.digest == digest:
                            return self._idle.pop(i)
                    return self._idle.pop()
                if self._live < self.size:
                    self._live += 1
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError("no expression worker became free")
                self._cond.wait(remaining)
        try:
            return _Worker()
        except BaseException:
            with self._cond:
                self._live -= 1
                self._cond.notify()
            raise

    def _release(self, worker: _Worker) -> None:
        with self._cond:
            if self._closed:
                worker.close()
                self._live -= 1
                return
            self._idle.append(worker)
            self._cond.notify()

    def _discard(self, worker: _Worker) -> None:
        worker.kill()
        with self._cond:
            self._live -= 1
            self.kills += 1
            self._cond.notify()

    def warm(self) -> None:
        """Start every worker now rather than on first use."""
        started = []
        try:
            for _ in range(self.size):
                with self._cond:
                    if self._live >= self.size:
                        break
                    self._live += 1
                try:
                    started.append(_Worker())
                except BaseException:
                    with self._cond:
                        self._live -= 1
                    raise
        finally:
            for w in started:
                self._release(w)

    def run(
        self,
        parts: list[tuple[str, str, int]],
        payload: bytes,
        digest: str,
        bounds: Bounds,
        item_index: int,
    ) -> Value:
        worker = self._acquire(digest)
        evaluating = False  # whether the clock, and not the scope transfer, is what ran out
        try:
            message = {
                "parts": parts,
                "digest": digest,
                "scope": None if worker.digest == digest else payload,
                "bounds": bounds.model_dump(),
                "item_index": item_index,
            }
            worker.write(message)
            answer = worker.read(time.monotonic() + LOAD_TIMEOUT_S)
            if answer.get("s") == "need":
                message["scope"] = payload
                worker.write(message)
                answer = worker.read(time.monotonic() + LOAD_TIMEOUT_S)
            if answer.get("s") != "loaded":
                raise _Died()
            worker.digest = digest
            evaluating = True
            deadline = time.monotonic() + bounds.max_wall_ms / 1000
            answer = worker.read(deadline + PARENT_GRACE_S)
        except _Timeout:
            self._discard(worker)
            _log.warning(
                "expression evaluation: no answer within %d ms and %.3f s of grace while %s; "
                "worker killed. The clock ran out, not the cost budget.",
                bounds.max_wall_ms,
                PARENT_GRACE_S,
                "evaluating" if evaluating else "loading the scope",
            )
            raise limit_exceeded(WALL_BOUND, bounds) from None
        except _Died:
            self._discard(worker)
            code = worker.proc.returncode
            if code in (-signal.SIGABRT, -signal.SIGSEGV, -signal.SIGBUS):
                raise limit_exceeded(MEMORY_BOUND, bounds) from None  # allocation refused
            if code == -signal.SIGALRM:
                _log.warning(
                    "expression evaluation: the worker's own timer ended it at %d ms.",
                    bounds.max_wall_ms,
                )
            else:
                _log.warning(
                    "expression evaluation: the worker died (returncode %s) while %s, before the "
                    "%d ms deadline; reported as the clock.",
                    code,
                    "evaluating" if evaluating else "loading the scope",
                    bounds.max_wall_ms,
                )
            raise limit_exceeded(WALL_BOUND, bounds) from None  # its own timer, or killed
        except BaseException:
            self._discard(worker)
            raise
        self._release(worker)
        late = time.monotonic() - (deadline + PARENT_GRACE_S)
        if late > 0:
            # The only path that throws away work the worker completed. Nothing about the
            # expression, the data or the tenant was wrong here, so say so where it can be read
            # (oaf-kernel#251): the node error cannot carry it without varying with the host.
            _log.warning(
                "expression evaluation: a %s answer was discarded, read %.3f s past the %d ms "
                "deadline and %.3f s of grace. The caller was late, not the expression.",
                "successful" if answer.get("s") == "ok" else "failed",
                late,
                bounds.max_wall_ms,
                PARENT_GRACE_S,
            )
            raise limit_exceeded(WALL_BOUND, bounds)
        if answer.get("s") == "ok":
            value: Value = answer["v"]
            return value
        raise ExpressionError(Problem.model_validate(answer["p"]), str(answer.get("m", "")))

    def close(self) -> None:
        with self._cond:
            self._closed = True
            idle, self._idle = self._idle, []
            self._live -= len(idle)
            self._cond.notify_all()
        for w in idle:
            w.close()


_default: WorkerPool | None = None
_default_lock = threading.Lock()


def default_pool() -> WorkerPool:
    global _default
    with _default_lock:
        if _default is None or _default._closed:
            _default = WorkerPool()
            atexit.register(_default.close)
        return _default


# --------------------------------------------------------------------------------------------
# The worker program
# --------------------------------------------------------------------------------------------


def _read_frame(stream: IO[bytes]) -> bytes | None:
    head = stream.read(_HEADER.size)
    if len(head) < _HEADER.size:
        return None
    (n,) = _HEADER.unpack(head)
    body = b""
    while len(body) < n:
        chunk = stream.read(n - len(body))
        if not chunk:
            return None
        body += chunk
    return body


def _address_space() -> int | None:
    try:
        with open("/proc/self/statm") as f:
            return int(f.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return None


def _limit_memory(bounds: Bounds | None) -> None:
    """Lower the soft RLIMIT_AS for one evaluation (``None`` lifts it again)."""
    try:
        import resource

        _, hard = resource.getrlimit(resource.RLIMIT_AS)
        if bounds is None:
            resource.setrlimit(resource.RLIMIT_AS, (hard, hard))
            return
        used = _address_space()
        if used is None:
            return
        soft = used + memory_headroom(bounds)
        if hard != resource.RLIM_INFINITY:
            soft = min(soft, hard)
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
    except (ImportError, ValueError, OSError):
        pass


def main() -> None:
    from oaf_kernel.expressions import engine
    from oaf_kernel.expressions.render import Part

    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    sys.stdout = sys.stderr  # nothing printed may corrupt the answers
    signal.signal(signal.SIGALRM, signal.SIG_DFL)  # the evaluation timer ends this process
    engine.environment()

    def send(answer: dict[str, Any]) -> None:
        _write_frame(stdout, json.dumps(answer, ensure_ascii=False).encode())

    held: tuple[str, Any] | None = None
    send({"s": "ready"})
    while True:
        frame = _read_frame(stdin)
        if frame is None:
            return
        msg = pickle.loads(frame)  # from the parent process only
        if msg["scope"] is not None:
            held = (msg["digest"], engine.activation_for(pickle.loads(msg["scope"])))
        elif held is None or held[0] != msg["digest"]:
            send({"s": "need"})
            continue
        parts = [Part(k, t, s) for k, t, s in msg["parts"]]
        bounds = Bounds.model_validate(msg["bounds"])
        send({"s": "loaded"})  # the wall clock starts now
        _limit_memory(bounds)
        signal.setitimer(signal.ITIMER_REAL, bounds.max_wall_ms / 1000)
        try:
            value = engine.evaluate_parts(parts, held[1], bounds, msg["item_index"])
            signal.setitimer(signal.ITIMER_REAL, 0)
            _limit_memory(None)
            send({"s": "ok", "v": value})
        except MemoryError:
            signal.setitimer(signal.ITIMER_REAL, 0)
            _limit_memory(None)
            err = limit_exceeded(MEMORY_BOUND, bounds)
            send({"s": "err", "p": err.problem.model_dump(mode="json"), "m": str(err)})
        except ExpressionError as err:
            signal.setitimer(signal.ITIMER_REAL, 0)
            _limit_memory(None)
            send({"s": "err", "p": err.problem.model_dump(mode="json"), "m": str(err)})
        except Exception as exc:  # an evaluator fault is that item's error, never a crash
            signal.setitimer(signal.ITIMER_REAL, 0)
            _limit_memory(None)
            detail = f"{type(exc).__name__}: {exc}"[:200]
            problem = {
                "code": "expression.type_mismatch",
                "position": None,
                "message_key": "expression.type_mismatch",
                "params": {"reason": "evaluation", "detail": detail},
            }
            send(
                {"s": "err", "p": problem, "m": f"The expression could not be evaluated: {detail}"}
            )


if __name__ == "__main__":
    main()
