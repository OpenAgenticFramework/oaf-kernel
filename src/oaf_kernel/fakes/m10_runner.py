# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeRunner``: M10's fake for ``Boxes``, ``RunnerHealth`` and ``RunnerBackend`` (section 6).

In memory: no container and no network. ``start_box`` enforces the spec rules it can check without a
backend and records the resolved spec; the run token stays a ``SecretStr`` there and is never echoed
in a returned value, an error or a ``repr``. The fake is its own ``RunnerBackend``: ``start_box``
calls ``create_network`` and ``create_box`` on itself, and ``stop_box`` and the sweeper call
``destroy_box``, so ``list_boxes`` shows what a backend would hold.

Test seams: ``fail_next(operation, code)`` (section 5 codes only), ``runner_check_problems``,
``crash`` and ``runner_offline`` (which call the configured ``BoxStateReporter``, M09's
``report_box_state``), ``sweep`` (the sweeper rule against the configured ``ClaimCheck``,
``oaf.claim_is_current``), ``tenant_lifecycle`` and ``advance``.

Worker rulings (oaf-kernel#83; the contract is silent on each):

- ``box.stale_fencing``: a spec whose ``fencing`` is below the highest generation already started
  for the same tenant and run. An equal or higher generation starts a box.
- ``start_box`` checks in this order: injected failure, image, limits, remote injection, fencing,
  then (phase 3) package pins and minting, all before any network or box exists.
- **Package mounts (phase 3).** Every ``BoxSpec.packages`` entry must equal, digest included, a pin
  of the run's ``M09.get_run_pins`` (the ``run_pins`` reader), and must carry a digest; otherwise
  ``box.package_unavailable``. Without a reader a spec naming packages is refused the same way.
- **Minted credentials (phase 3).** Each ``BoxSpec.minted`` connection is minted through M3's
  ``mint_for_run`` (the ``minter``) under the run's credential; M3's refusals are raised unchanged
  and leave nothing behind: any failure after the first mint of a start -- a later mint, the
  network, the backend's box -- revokes exactly the tokens that start minted (``revoke_minted``)
  before it is raised, and never a live box's tokens of the same run. ``fail_backend`` makes the
  next ``create_network`` or ``create_box`` fail. Without a minter a spec naming one is
  ``box.start_failed``. The fake
  keeps what was minted per box (``minted_for``); the value stays a ``SecretStr``.
- ``stop_box`` on an id that names no box of the caller's tenant is ``box.not_found``; on a box
  already ``gone`` it does nothing.
- ``crash`` and ``runner_offline`` report ``lost`` with the context the box was started under,
  mark the box ``stopping`` and destroy its backend object; a ``stopping`` box the sweeper has not
  reached counts in ``capacity().failing_boxes``. ``runner_offline``'s reason is ``runner_offline``.
- ``sweep`` takes every box not ``gone`` that is ``stopping`` (reason ``stopping``) or whose claim
  is not current (reason ``claim_not_current``), destroys its backend object and marks it ``gone``;
  without a configured ``ClaimCheck`` every claim counts as current. It then destroys every backend
  object that no live row names (section 2: "The sweeper also removes any backend object with no
  ``boxes`` row"), reported as ``(None, backend_ref, "no_row")``. It reports nothing to M9.
- ``tenant_lifecycle(tenant_id)`` is what ``m10_runner.on_tenant_lifecycle`` does on a suspended or
  deleted tenant: every box of the tenant that is not ``gone`` becomes ``stopping``, for the
  sweeper. It reports nothing to M9 and destroys nothing itself.
- Boxes run on the constructor's ``runner_id`` (``None``: local), so ``runner_offline`` has
  something to reach without a remote backend.
- ``get_box`` names no credential kinds in the contract and refuses none.

Worker rulings (oaf-kernel#175; the contract gives the operation and its codes):

- **Workspace snapshots.** ``snapshot_workspace`` stores the box's workspace through the
  configured ``files`` (M18's ``store_file``, under the caller's run credential, owner
  ``OwnerRef(kind="run", id=<run id>)``) and answers its file id and the SHA-256 of the bytes.
  Without ``files`` it is ``box.snapshot_failed``, as a spec naming a minted connection is
  ``box.start_failed`` without a minter. The fake's workspace is a mapping of path to bytes, set
  with ``write_workspace`` and read with ``workspace``; it is stored as canonical JSON, which is
  the fake's archive format and nobody else's business.
- **Quiesced before capture** (review round 1). The first thing a snapshot does is quiesce the
  box: from then on ``write_workspace`` is refused (it answers ``False``), ``attach_box`` never
  returns it, and the only calls left are another ``snapshot_workspace`` (the same bytes, the same
  digest) and ``stop_box``. Its row stays ``running`` until ``stop_box``.
- **A failed store resumes the box** (review round 2): when the store fails, the call that
  quiesced the box un-quiesces it before answering ``box.snapshot_failed``, so the run carries on
  writing and M9 may try again. A box an earlier, successful snapshot quiesced stays quiesced.
- **No expiry of its own** (review round 2): ``store_file`` takes none; M18 derives the file's
  expiry from the owning run (null while the run is live, its ``retain_until`` once M9 sets it).
- Checks, in order: injected failure, credential kind, the box is the caller's and ``running``
  (``box.not_found``), ``fencing`` is the box's and its claim is current (``box.stale_fencing``),
  then quiesce, capture and store.
- **The restore reads M18 every time** (review round 1). ``start_box`` with
  ``workspace_snapshot`` asks the configured ``files`` under the new claim's run credential for
  the file's metadata (it must be a ``stored`` file owned by this run, not past its
  ``expires_at``), issues a download link, fetches the bytes and checks the digest against them.
  The fake keeps no copy of what it saved, so a restarted runner restores the same way, and a
  deleted or expired file is not restored. Any failure is ``box.start_failed``, checked after the
  package pins and before any mint, so nothing is left behind.

Worker ruling (oaf-kernel#179):

- **An engine box needs its count.** A spec with an ``engine_spec`` and no ``model_calls_used``
  is ``box.start_failed``, checked after the fencing and before the package pins: without M9's
  count the broker would start the run's steps at zero in the new box. A box that runs no engine
  needs none. The fake has no broker of its own; ``FakeBroker.open_run`` takes the count.

Amended 2026-11-26 (oaf-runner#94):

- **A long-lived run's steps are per input.** A spec with an ``input_seq`` and no ``engine_spec``
  is ``box.start_failed``, beside the engine count. ``begin_input`` checks the box and its fencing
  exactly as ``snapshot_workspace`` does, records ``(run_id, input_seq)`` in ``inputs_begun`` and,
  when the fake was given a ``step_counter`` (a ``FakeBroker``), calls its ``begin_input``, which
  applies M9's count for the input by the reopen rule.

Amended 2026-11-20 (OpenAgenticFramework#379, ruling P4S-41):

- **A system box's credential-free hosts.** ``BoxSpec.credential_free_hosts`` non-empty on a box
  that is not ``kind="system"``, an entry that is not a plain lowercase DNS name, or a host given
  twice is ``box.start_failed`` (``credential_free_hosts_admitted``), checked beside the engine
  count and before the package pins, so nothing is created. ``FakeBroker.open_run`` takes the
  hosts.
"""

import base64
import hashlib
import json
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal, Protocol, get_args
from urllib.parse import urlsplit

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m03_vault import MintedCredential
from oaf_kernel.contracts.m09_orchestrator import PackagePin, RunPins
from oaf_kernel.contracts.m10_runner import (
    EGRESS_UNREACHABLE,
    ERROR_CODES,
    FETCH_ROUTE_OWNERS,
    NO_REDIRECT_ROUTE_KINDS,
    RESPONSE_HEADER_ALLOWLIST,
    BackendBox,
    Box,
    BoxSpec,
    BoxStateReporter,
    BoxStatus,
    ClaimCheck,
    Limits,
    NetworkHandle,
    OAuthExchangeRequest,
    OutboundRequest,
    OutboundResponse,
    ResolvedBoxSpec,
    RunnerCapacity,
    RunnerCheck,
    RunnerProblem,
    RunnerProblemCode,
    WorkspaceSnapshot,
    credential_free_hosts_admitted,
)
from oaf_kernel.contracts.m18_files import FileMeta, Link, OwnerRef
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.ids import new_id
from oaf_kernel.internal.identity import current_service

__all__ = [
    "DEFAULT_LIMITS",
    "MAXIMUM_LIMITS",
    "OPERATIONS",
    "FakeOAuthExchange",
    "FakeRunner",
    "SentExchange",
    "SnapshotFiles",
    "StepCounter",
    "SweptBox",
]

# Section 2: "Defaults and maximums (1 / 1,024 / 2,048 / 3,600 and 4 / 8,192 / 20,480 / 7 days) are
# the fake's constructor arguments, not constants" -- these are only the arguments' defaults.
DEFAULT_LIMITS = Limits(cpu=1, memory_mb=1024, disk_mb=2048, run_time_s=3600)
MAXIMUM_LIMITS = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)

# The operations ``fail_next`` can fail: the ``Boxes`` Protocol's.
OPERATIONS = frozenset(
    {
        "start_box",
        "stop_box",
        "attach_box",
        "get_box",
        "snapshot_workspace",
        "begin_input",
        "check_runner_labels",
    }
)

_RUN: frozenset[CredentialKind] = frozenset({"run"})
_LABEL_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation"})
_LIMIT_FIELDS = ("cpu", "memory_mb", "disk_mb", "run_time_s")
_PROBLEM_CODES = frozenset(get_args(RunnerProblemCode))

# What the sweeper returns per object: exactly ``(box_id, backend_ref, reason)``, no tenant data;
# ``box_id`` is None for a backend object that no ``boxes`` row names.
SweptBox = tuple[str | None, str, str]


def _error(code: str, **details: object) -> ApiError:
    return ApiError(code, status=ERROR_CODES[code], details=dict(details))


def _require(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
    if ctx.credential not in kinds:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


class Minter(Protocol):
    """M03's ``mint_for_run`` and ``revoke_minted`` (``RunCredentials``): ``start_box`` mints, and
    revokes exactly what that start minted when the start then fails."""

    async def mint_for_run(self, ctx: TenantContext, connection_id: str) -> MintedCredential: ...

    async def revoke_minted(self, ctx: TenantContext, minted_ids: Sequence[str]) -> None: ...


class RunPinsReader(Protocol):
    """M09's ``get_run_pins``, which a box's package mounts are checked against."""

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins: ...


class SnapshotFiles(Protocol):
    """What a workspace snapshot needs of M18: ``store_file`` to save it, ``get_file`` and
    ``issue_download_link`` to read it back, and ``fetch``, the runner's own GET of that link."""

    async def store_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        data: AsyncIterator[bytes],
    ) -> FileMeta: ...

    async def get_file(self, ctx: TenantContext, file_id: str) -> FileMeta: ...

    async def issue_download_link(self, ctx: TenantContext, file_id: str) -> Link: ...

    async def fetch(self, link: Link) -> bytes: ...


async def _one_chunk(data: bytes) -> AsyncIterator[bytes]:
    yield data


@dataclass
class _Row:
    """One ``boxes`` row; ``ctx`` is what the box was started under, for M9's reports."""

    box: Box
    tenant: str
    ref: str
    network_id: str
    ctx: TenantContext = field(repr=False)
    quiesced: bool = False


class StepCounter(Protocol):
    """What ``FakeRunner.begin_input`` tells: ``FakeBroker.begin_input`` (oaf-runner#94)."""

    def begin_input(
        self, tenant_id: str, run_id: str, input_seq: int, model_calls_used: int
    ) -> None: ...


class FakeRunner:
    """``Boxes``, ``RunnerHealth`` and ``RunnerBackend`` in memory (M10 section 6)."""

    def __init__(
        self,
        *,
        images: Iterable[str],
        default_limits: Limits = DEFAULT_LIMITS,
        maximum_limits: Limits = MAXIMUM_LIMITS,
        reporter: BoxStateReporter | None = None,
        claim_check: ClaimCheck | None = None,
        runner_labels: Iterable[str] = (),
        runner_id: str | None = None,
        capacity: int = 100,
        installation_wide_egress_entries: int = 0,
        clock: FakeClock | None = None,
        minter: Minter | None = None,
        run_pins: RunPinsReader | None = None,
        files: SnapshotFiles | None = None,
        step_counter: "StepCounter | None" = None,
    ) -> None:
        self.images = frozenset(images)  # the platform list
        self.step_counter = step_counter
        #: oaf-runner#94: every ``begin_input`` that passed its checks, as ``(run_id, input_seq)``.
        self.inputs_begun: list[tuple[str, int]] = []
        self.files = files
        self._workspaces: dict[str, dict[str, bytes]] = {}  # box id -> path -> bytes
        self.minter = minter
        self.run_pins = run_pins
        self._minted: dict[str, dict[str, MintedCredential]] = {}  # box id -> connection -> minted
        self._backend_fail: set[str] = set()
        self.default_limits = default_limits
        self.maximum_limits = maximum_limits
        self.reporter = reporter
        self.claim_check = claim_check
        self.runner_labels = frozenset(runner_labels)
        self.runner_id = runner_id
        self.clock = clock or FakeClock()
        self._capacity = capacity
        self._egress_entries = installation_wide_egress_entries
        self._addresses = 0
        # Every spec start_box accepted, resolved; the run token is kept, masked, for the backend.
        self.started: list[ResolvedBoxSpec] = []
        self._rows: dict[str, _Row] = {}
        self._fencing: dict[tuple[str, str], int] = {}  # (tenant, run id) -> highest generation
        self._backend: dict[str, BackendBox] = {}  # ref -> object
        self._networks: dict[str, str] = {}  # network id -> run id
        self._box_network: dict[str, str] = {}  # ref -> network id
        self._fail: dict[str, str] = {}
        self._problems: list[RunnerProblem] = []

    def __repr__(self) -> str:
        return f"FakeRunner(boxes={len(self._rows)}, backend={len(self._backend)})"

    # --- hooks ----------------------------------------------------------------------------------

    def fail_next(self, operation: str, code: str) -> None:
        """The next call of ``operation`` (a ``Boxes`` method) raises ``code`` (section 5 only)."""
        if code not in ERROR_CODES:
            raise ValueError(f"{code!r} is not an M10 section 5 code")
        if operation not in OPERATIONS:
            raise ValueError(f"{operation!r} is not an operation fail_next can fail")
        self._fail[operation] = code

    def runner_check_problems(self, problems: Iterable[RunnerProblemCode | RunnerProblem]) -> None:
        """What ``runner_check`` reports from now on; empty means isolation works."""
        found: list[RunnerProblem] = []
        for problem in problems:
            if isinstance(problem, RunnerProblem):
                found.append(problem)
            elif problem in _PROBLEM_CODES:
                found.append(RunnerProblem.of(problem))
            else:
                raise ValueError(f"{problem!r} is not a runner problem code")
        self._problems = found

    async def crash(self, box_id: str, reason: str) -> None:
        """The box died: report ``lost`` to M9 and leave the row ``stopping`` for the sweeper."""
        row = self._rows.get(box_id)
        if row is None or row.box.status != "running":
            raise ValueError(f"{box_id!r} is not a running box")
        await self._lose(row, reason)

    async def runner_offline(self, runner_id: str) -> None:
        """Every running box on ``runner_id`` is lost, reason ``runner_offline``."""
        for row in list(self._rows.values()):
            if row.box.runner_id == runner_id and row.box.status == "running":
                await self._lose(row, "runner_offline")

    async def sweep(self) -> list[SweptBox]:
        """The sweeper rule (section 2, *The box sweeper*): no credential, no tenant data."""
        swept: list[SweptBox] = []
        for row in list(self._rows.values()):
            if row.box.status == "gone":
                continue
            if row.box.status == "stopping":
                reason = "stopping"
            elif self.claim_check is not None and not await self.claim_check(
                row.box.run_id, row.box.fencing
            ):
                reason = "claim_not_current"
            else:
                continue
            await self._teardown(row)
            swept.append((row.box.id, row.ref, reason))
        live = {row.ref for row in self._rows.values() if row.box.status != "gone"}
        for orphan in [b for b in self._backend.values() if b.ref not in live]:
            await self.destroy_box(orphan)
            swept.append((None, orphan.ref, "no_row"))
        return swept

    async def tenant_lifecycle(self, tenant_id: str) -> None:
        """The tenant was suspended or deleted: its boxes become ``stopping`` for the sweeper."""
        for row in self._rows.values():
            if row.tenant == tenant_id and row.box.status != "gone":
                self._set(row, "stopping")

    def advance(self, seconds: float) -> None:
        self.clock.advance(timedelta(seconds=seconds))

    def write_workspace(self, box_id: str, files: Mapping[str, bytes]) -> bool:
        """The run writes ``files`` (path -> bytes) into its workspace, over what was there. False,
        and nothing written, once a snapshot has quiesced the box."""
        row = self._rows.get(box_id)
        if row is None or row.box.status != "running":
            raise ValueError(f"{box_id!r} is not a running box")
        if row.quiesced:
            return False
        self._workspaces.setdefault(box_id, {}).update(files)
        return True

    def workspace(self, box_id: str) -> dict[str, bytes]:
        """The box's workspace now (a copy): empty for a fresh box, restored for a resumed one."""
        return dict(self._workspaces.get(box_id, {}))

    def _raise_if_told(self, operation: str) -> None:
        code = self._fail.pop(operation, None)
        if code is not None:
            raise _error(code)

    async def _lose(self, row: _Row, reason: str) -> None:
        if self.reporter is None:
            raise ValueError("no BoxStateReporter is configured")
        backend = self._backend.get(row.ref)
        if backend is not None:
            await self.destroy_box(backend)
        self._set(row, "stopping")
        await self.reporter(row.ctx, row.box.run_id, row.box.fencing, "lost", reason)

    async def _teardown(self, row: _Row) -> None:
        backend = self._backend.get(row.ref)
        if backend is not None:
            await self.destroy_box(backend)
        self._networks.pop(row.network_id, None)
        self._set(row, "gone")

    @staticmethod
    def _set(row: _Row, status: BoxStatus) -> None:
        row.box = row.box.model_copy(update={"status": status})

    def _own(self, ctx: TenantContext, box_id: str) -> _Row:
        row = self._rows.get(box_id)
        if row is None or row.tenant != ctx.tenant_id:
            raise _error("box.not_found")
        return row

    # --- Boxes ----------------------------------------------------------------------------------

    async def start_box(self, ctx: TenantContext, spec: BoxSpec) -> Box:
        _require(ctx, _RUN)
        self._raise_if_told("start_box")
        if spec.image not in self.images:
            raise _error("box.image_not_allowed")
        for name in _LIMIT_FIELDS:
            if getattr(spec.limits, name) > getattr(self.maximum_limits, name):
                raise _error("box.limit_above_maximum", limit=name)
        if spec.injected and (spec.runner_group_id is not None or spec.runner_labels):
            raise _error("box.injection_refused_remote")
        key = (ctx.tenant_id, spec.run_id)
        if spec.fencing < self._fencing.get(key, 0):
            raise _error("box.stale_fencing")
        if spec.engine_spec is not None and spec.model_calls_used is None:
            raise _error("box.start_failed")  # oaf-kernel#179: no count, no engine box
        if spec.input_seq is not None and spec.engine_spec is None:
            raise _error("box.start_failed")  # oaf-runner#94: an input count needs an engine
        if not credential_free_hosts_admitted(spec.kind, spec.credential_free_hosts):
            raise _error("box.start_failed")  # OpenAgenticFramework#379: before anything exists
        await self._check_packages(ctx, spec.run_id, spec.packages)
        restored = await self._restorable(ctx, spec)
        if spec.minted and self.minter is None:
            raise _error("box.start_failed")
        minted: dict[str, MintedCredential] = {}
        try:
            for ref in spec.minted:
                assert self.minter is not None
                minted[ref.connection_id] = await self.minter.mint_for_run(ctx, ref.connection_id)
            resolved = ResolvedBoxSpec.resolve(spec, self.maximum_limits)
            network = await self.create_network(spec.run_id)
            backend = await self.create_box(resolved, network)
        except BaseException:
            # Nothing this start minted outlives it; another start's tokens are not touched.
            ids = [m.id for m in minted.values() if m.id is not None]
            if ids and self.minter is not None:
                await self.minter.revoke_minted(ctx, ids)
            raise
        self._fencing[key] = spec.fencing
        self.started.append(resolved)
        box = Box(
            id=new_id("box"),
            run_id=spec.run_id,
            fencing=spec.fencing,
            backend="fake",
            runner_id=self.runner_id,
            status="running",
            created_at=self.clock.now(),
        )
        self._rows[box.id] = _Row(
            box=box, tenant=ctx.tenant_id, ref=backend.ref, network_id=network.network_id, ctx=ctx
        )
        self._minted[box.id] = minted
        self._workspaces[box.id] = restored
        return box

    async def _restorable(self, ctx: TenantContext, spec: BoxSpec) -> dict[str, bytes]:
        """The workspace a new box starts with: the snapshot's files read back from M18, or
        nothing. Never from memory: the runner keeps no copy of what it saved."""
        wanted = spec.workspace_snapshot
        if wanted is None:
            return {}
        if self.files is None:
            raise _error("box.start_failed")
        try:
            meta = await self.files.get_file(ctx, wanted.file_id)
            if (
                meta.owner != OwnerRef(kind="run", id=spec.run_id)
                or meta.state != "stored"
                or (meta.expires_at is not None and meta.expires_at <= self.clock.now())
            ):
                raise _error("box.start_failed")
            data = await self.files.fetch(await self.files.issue_download_link(ctx, wanted.file_id))
        except ApiError:
            raise _error("box.start_failed") from None
        if "sha256:" + hashlib.sha256(data).hexdigest() != wanted.digest:
            raise _error("box.start_failed")
        try:
            archive = json.loads(data)
            return {str(path): bytes.fromhex(hexed) for path, hexed in archive.items()}
        except (ValueError, AttributeError, TypeError):
            raise _error("box.start_failed") from None

    async def _check_packages(
        self, ctx: TenantContext, run_id: str, packages: Sequence[PackagePin]
    ) -> None:
        if not packages:
            return
        if self.run_pins is None:
            raise _error("box.package_unavailable")
        pinned = (await self.run_pins.get_run_pins(ctx, run_id)).packages
        for package in packages:
            if package.identity_digest is None or package not in pinned:
                raise _error("box.package_unavailable")

    def minted_for(self, box_id: str) -> dict[str, datetime]:
        """The connections minted for the box at start, and each token's expiry."""
        return {c: m.expires_at for c, m in self._minted.get(box_id, {}).items()}

    async def stop_box(self, ctx: TenantContext, box_id: str, reason: str) -> None:
        _require(ctx, _RUN)
        self._raise_if_told("stop_box")
        row = self._own(ctx, box_id)
        if row.box.status != "gone":
            await self._teardown(row)

    async def attach_box(self, ctx: TenantContext, run_id: str, fencing: int) -> Box | None:
        _require(ctx, _RUN)
        self._raise_if_told("attach_box")
        # Only a box whose fencing equals the current claim's is attachable (section 2).
        if self.claim_check is not None and not await self.claim_check(run_id, fencing):
            return None
        for row in self._rows.values():
            box = row.box
            if (row.tenant, box.run_id, box.fencing) != (ctx.tenant_id, run_id, fencing):
                continue
            if box.status == "running" and not row.quiesced and row.ref in self._backend:
                return box
        return None

    async def get_box(self, ctx: TenantContext, box_id: str) -> Box:
        self._raise_if_told("get_box")
        return self._own(ctx, box_id).box

    async def snapshot_workspace(
        self, ctx: TenantContext, box_id: str, fencing: int
    ) -> WorkspaceSnapshot:
        self._raise_if_told("snapshot_workspace")
        _require(ctx, _RUN)
        row = self._own(ctx, box_id)
        if row.box.status != "running":
            raise _error("box.not_found")
        if fencing != row.box.fencing or (
            self.claim_check is not None and not await self.claim_check(row.box.run_id, fencing)
        ):
            raise _error("box.stale_fencing")
        if self.files is None:
            raise _error("box.snapshot_failed")
        # Quiesce first: nothing the run writes after this point exists only in a destroyed box.
        # Undone only by the call that did it, and only when its store failed: a box an earlier
        # snapshot quiesced stays quiesced, since M9 may hold that snapshot already.
        quiesced_here = not row.quiesced
        row.quiesced = True
        files = dict(self._workspaces.get(box_id, {}))
        archive = json.dumps(
            {path: data.hex() for path, data in files.items()}, sort_keys=True
        ).encode()
        digest = "sha256:" + hashlib.sha256(archive).hexdigest()
        try:
            meta = await self.files.store_file(
                ctx,
                OwnerRef(kind="run", id=row.box.run_id),
                "workspace-snapshot.json",
                "application/json",
                _one_chunk(archive),
            )
        except ApiError:
            if quiesced_here:
                row.quiesced = False  # resumed: the run is not left stuck in a frozen box
            raise _error("box.snapshot_failed") from None
        return WorkspaceSnapshot(file_id=meta.id, digest=digest)

    async def begin_input(
        self, ctx: TenantContext, box_id: str, fencing: int, input_seq: int, model_calls_used: int
    ) -> None:
        """M9 recorded the box's next input as the run's current one (oaf-runner#94): the broker
        applies M9's count for it by the reopen rule."""
        self._raise_if_told("begin_input")
        _require(ctx, _RUN)
        if type(input_seq) is not int or input_seq < 1:
            raise ValueError("input_seq is at least 1")
        if type(model_calls_used) is not int or model_calls_used < 0:
            raise ValueError("model_calls_used is never negative")
        row = self._own(ctx, box_id)
        if row.box.status != "running":
            raise _error("box.not_found")
        if fencing != row.box.fencing or (
            self.claim_check is not None and not await self.claim_check(row.box.run_id, fencing)
        ):
            raise _error("box.stale_fencing")
        self.inputs_begun.append((row.box.run_id, input_seq))
        if self.step_counter is not None:
            self.step_counter.begin_input(
                ctx.tenant_id, row.box.run_id, input_seq, model_calls_used
            )

    async def check_runner_labels(self, ctx: TenantContext, labels: list[str]) -> list[str]:
        _require(ctx, _LABEL_KINDS)
        self._raise_if_told("check_runner_labels")
        return [label for label in labels if label not in self.runner_labels]

    # --- RunnerHealth ---------------------------------------------------------------------------

    async def runner_check(self) -> RunnerCheck:
        return RunnerCheck.of(list(self._problems))

    async def capacity(self) -> RunnerCapacity:
        statuses = [row.box.status for row in self._rows.values()]
        return RunnerCapacity(
            boxes_running=statuses.count("running"),
            capacity=self._capacity,
            failing_boxes=statuses.count("stopping"),
            installation_wide_egress_entries=self._egress_entries,
        )

    # --- RunnerBackend --------------------------------------------------------------------------

    def fail_backend(self, operation: Literal["create_network", "create_box"]) -> None:
        """The backend's next ``operation`` fails (``box.start_failed``), as Docker refusing."""
        self._backend_fail.add(operation)

    async def create_network(self, run_id: str) -> NetworkHandle:
        if "create_network" in self._backend_fail:
            self._backend_fail.discard("create_network")
            raise _error("box.start_failed")
        network = NetworkHandle(network_id=new_id("net"))
        self._networks[network.network_id] = run_id
        return network

    async def create_box(self, spec: ResolvedBoxSpec, network: NetworkHandle) -> BackendBox:
        if "create_box" in self._backend_fail:
            self._backend_fail.discard("create_box")
            raise _error("box.start_failed")
        # Monotonic, so a destroyed box's address is never handed to a live one.
        self._addresses += 1
        n = self._addresses + 1
        box = BackendBox(
            ref=new_id("bxr"),
            run_id=spec.run_id,
            fencing=spec.fencing,
            address=f"172.30.{n // 256 % 256}.{n % 256}",
        )
        self._backend[box.ref] = box
        self._box_network[box.ref] = network.network_id
        return box

    async def destroy_box(self, box: BackendBox) -> None:
        self._backend.pop(box.ref, None)
        network_id = self._box_network.pop(box.ref, None)
        if network_id is not None:
            self._networks.pop(network_id, None)

    async def list_boxes(self) -> list[BackendBox]:
        return list(self._backend.values())

    async def probe_isolation(self, box: BackendBox) -> list[RunnerProblem]:
        return list(self._problems)


@dataclass(frozen=True)
class SentExchange:
    """One token request as the token endpoint received it (``injected`` held as given).
    ``tenant`` is the tenant of the credential it was sent under: ``None`` for an
    ``oauth_exchange``, the refresh job's tenant for a ``proxy_fetch`` of route kind ``oauth``."""

    url: str
    method: str
    headers: dict[str, str]
    injected: dict[str, str] = field(repr=False)
    body: bytes = field(repr=False)
    tenant: str | None = None


@dataclass(frozen=True)
class _Answer:
    status: int
    headers: dict[str, str]
    body: bytes
    private: bool


class FakeOAuthExchange:
    """``RunnerInternalV1.oauth_exchange`` in memory (ruling R28; oaf-kernel#185).

    It reads the calling service (``current_service``) and the bound credential
    (``current_tenant_context``) the way a handler mounted with ``mount_internal`` sees them, and
    holds every rule of the operation itself: service ``api`` only, no credential, audited with the
    flow id before anything is sent (``fail_audit`` makes the audit fail, and nothing is sent), one
    POST, no redirect (a 3xx is ``egress.unreachable``), and a private endpoint admitted only by a
    ``tenants: all`` allowlist entry of route kind ``oauth``. The token endpoints are scripted with
    ``serve``; an endpoint not served is unreachable.

    ``proxy_fetch`` serves the token **refresh** (route kind ``oauth``, oaf-kernel#187) over the
    same endpoints and allowlist: the route kind only from its ``FETCH_ROUTE_OWNERS`` row
    (service ``api``, kind ``job``), one POST with no redirect, and a private endpoint admitted by
    an ``oauth`` entry of the credential's tenant or of ``tenants: all``. It serves M13's chat
    delivery (route kind ``chat_delivery``, oaf-kernel#231) the same way: service ``api`` under
    ``run`` only, one POST with no redirect, a private server admitted by a ``chat_delivery``
    entry of the run's tenant or of ``tenants: all``. Other route kinds are not served by this
    fake.
    """

    def __init__(self) -> None:
        self._answers: dict[str, _Answer] = {}
        self._allow: set[tuple[str, str | None, str]] = set()
        self._audit_down = False
        self.audited: list[str] = []
        self.sent: list[SentExchange] = []

    def serve(
        self,
        url: str,
        *,
        status: int = 200,
        body: bytes = b"",
        headers: Mapping[str, str] | None = None,
        private: bool = False,
    ) -> None:
        """What the token endpoint at ``url`` answers; ``private``: its host resolves to an
        address the address check refuses unless an allowlist entry admits it."""
        self._answers[url] = _Answer(status, dict(headers or {}), body, private)

    def allow(self, host: str, *, tenant: str | None, route_kind: str) -> None:
        """An operator allowlist entry for ``host``: ``tenant=None`` is ``tenants: all``."""
        self._allow.add((host, tenant, route_kind))

    def fail_audit(self) -> None:
        """Every later audit write fails."""
        self._audit_down = True

    def _admitted(self, host: str, tenant: str | None = None, route_kind: str = "oauth") -> bool:
        if (host, None, route_kind) in self._allow:
            return True
        return tenant is not None and (host, tenant, route_kind) in self._allow

    async def proxy_fetch(self, request: OutboundRequest) -> OutboundResponse:
        """``proxy_fetch`` for the one-hop route kinds: the token refresh (``oauth``,
        oaf-kernel#187) and M13's chat delivery (``chat_delivery``, oaf-kernel#231)."""
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("proxy_fetch is called with a bound credential")
        owner = FETCH_ROUTE_OWNERS.get(request.route_kind)
        if owner is None or current_service.get() != owner[0]:
            raise ApiError("auth.forbidden", status=403)
        if ctx.credential not in owner[1]:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        if request.route_kind not in NO_REDIRECT_ROUTE_KINDS:
            raise NotImplementedError("this fake serves only the one-hop route kinds")
        if request.method != "POST":  # the model admits nothing else; held here as well
            raise _error(EGRESS_UNREACHABLE)
        answer = self._answers.get(request.url)
        host = urlsplit(request.url).hostname or ""
        if answer is None or (
            answer.private and not self._admitted(host, ctx.tenant_id, request.route_kind)
        ):
            raise _error(EGRESS_UNREACHABLE)
        self.sent.append(
            SentExchange(
                url=request.url,
                method="POST",
                headers=dict(request.headers),
                injected={k: v.get_secret_value() for k, v in request.injected_headers.items()},
                body=request.body or b"",
                tenant=ctx.tenant_id,
            )
        )
        if 300 <= answer.status < 400:  # one hop: never followed, never returned
            raise _error(EGRESS_UNREACHABLE)
        return _outbound(answer)

    async def oauth_exchange(self, request: OAuthExchangeRequest) -> OutboundResponse:
        if current_service.get() != "api":
            raise ApiError("auth.forbidden", status=403)
        if current_tenant_context.get() is not None:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        if request.method != "POST":  # the model admits nothing else; held here as well
            raise _error(EGRESS_UNREACHABLE)
        if self._audit_down:
            raise _error(EGRESS_UNREACHABLE)
        self.audited.append(request.flow_id)
        answer = self._answers.get(request.token_url)
        host = urlsplit(request.token_url).hostname or ""
        if answer is None or (answer.private and not self._admitted(host)):
            raise _error(EGRESS_UNREACHABLE)
        self.sent.append(
            SentExchange(
                url=request.token_url,
                method="POST",
                headers=dict(request.headers),
                injected={k: v.get_secret_value() for k, v in request.injected_headers.items()},
                body=request.body,
            )
        )
        if 300 <= answer.status < 400:  # never followed, never returned
            raise _error(EGRESS_UNREACHABLE)
        return _outbound(answer)


def _outbound(answer: _Answer) -> OutboundResponse:
    return OutboundResponse(
        status=answer.status,
        headers={
            name.lower(): value
            for name, value in answer.headers.items()
            if name.lower() in RESPONSE_HEADER_ALLOWLIST
        },
        body=base64.b64encode(answer.body),
    )
