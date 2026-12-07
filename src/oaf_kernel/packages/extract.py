# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Safe extraction of an extension archive (ADR 0002 rule 1, ADR 0018 *Checks*).

The archive (``<name>-<version>.oafx``) is only transport. It is a tar archive, plain or gzip
compressed (worker ruling: ADR 0002 names the file, not its format; tar is what can carry the
executable bit the identity digest covers). Before any file is used, every entry is checked, and
the whole archive is refused on any of:

- a path that is absolute, has an empty, ``.`` or ``..`` segment, holds a backslash or NUL, or is
  not already NFC (``identity.check_entry_path``);
- a symlink, a hardlink, a character or block device, a FIFO, a sparse or contiguous file, or any
  other non-regular entry;
- a file with setuid, setgid or sticky set;
- the same path twice, or a file where a directory is needed;
- an archive that cannot be read;
- an archive past ``ExtractLimits``: more members than ``max_members``, a member larger than
  ``max_member_bytes``, more than ``max_total_bytes`` in all, or more uncompressed bytes per
  archive byte than ``max_ratio`` (a decompression bomb); a decompressed stream longer than that
  budget plus ``max_header_bytes``, whatever the headers say; a header record (PAX, long name)
  over ``max_read_bytes``. Plain tar and gzip only: bzip2, xz and anything else is refused.

The limits are enforced **while the headers stream past, before anything is written**: each
member's declared size is checked on its header, before the reader skips or reads its data, and
listing stops at the first member past ``max_members``, so neither a bomb nor a million-entry
archive is ever expanded to disk or held in memory. Writing then copies exactly the declared size
of each member, never more.

Extraction writes only regular files, ``0o755`` or ``0o644`` by the executable bit and nothing
else, under a **fresh** directory it creates itself. Each file is opened with ``O_EXCL`` and
``O_NOFOLLOW``. On any refusal the partial tree is removed before the error is raised. Every
refusal is ``package.entry_refused`` and never echoes the entry's name.
"""

import gzip
import os
import shutil
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from oaf_kernel.errors import ApiError
from oaf_kernel.packages.identity import ENTRY_REFUSED, check_entry_path

__all__ = ["DEFAULT_LIMITS", "ExtractLimits", "safe_extract"]


@dataclass(frozen=True)
class ExtractLimits:
    """Bounds on one archive (kernel defaults; a caller may pass tighter or looser ones)."""

    #: Entries of any kind, directories included.
    max_members: int = 10_000
    #: One regular file, uncompressed.
    max_member_bytes: int = 256 * 1024 * 1024
    #: Every regular file together, uncompressed.
    max_total_bytes: int = 1024 * 1024 * 1024
    #: Uncompressed bytes per byte of the archive file. A plain tar is below 1; a wheelhouse,
    #: already compressed, gzips to well under 10; a run of zeros gzips to about 1,000.
    max_ratio: int = 200
    #: Header and padding bytes allowed on top of the file budget: tar headers, PAX and GNU
    #: long-name records, block padding. 10,000 members with plain headers need about 10 MiB.
    max_header_bytes: int = 16 * 1024 * 1024
    #: The largest single read the tar reader may make: bounds one PAX or long-name header
    #: (read whole into memory by the reader) and nothing a regular extraction needs.
    max_read_bytes: int = 1024 * 1024


DEFAULT_LIMITS = ExtractLimits()
_GZIP_MAGIC = b"\x1f\x8b"


class _Stream(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...
    def seek(self, offset: int, whence: int = 0, /) -> int: ...
    def tell(self) -> int: ...
    def close(self) -> None: ...


class _BoundedReader:
    """The archive's **decompressed** stream as the tar reader sees it, bounded by position.

    Every read and seek is refused (``package.entry_refused``) once it would reach past
    ``limit`` decompressed bytes, before the reader parses or buffers anything there, so a header
    the member checks never see (a PAX record, a GNU long name, padding) still cannot expand the
    archive past its budget. A single read past ``max_read`` is refused too, which caps a PAX or
    long-name header the reader would hold whole in memory. Seeking from the end is refused: on
    a compressed stream it would decompress everything."""

    def __init__(self, inner: _Stream, limit: int, max_read: int) -> None:
        self._inner = inner
        self._limit = limit
        self._max_read = max_read

    def read(self, size: int | None = -1) -> bytes:
        if size is None or size < 0 or size > self._max_read:
            raise _refused()
        if self._inner.tell() + size > self._limit:
            raise _refused()
        return self._inner.read(size)

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self._inner.tell() + offset
        else:
            raise _refused()
        if target < 0 or target > self._limit:
            raise _refused()
        return self._inner.seek(target)

    def tell(self) -> int:
        return self._inner.tell()

    def close(self) -> None:
        self._inner.close()


_SPECIAL_BITS = stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX
_CHUNK = 1 << 16


def _refused() -> ApiError:
    return ApiError(ENTRY_REFUSED, status=400)


def _member_path(member: tarfile.TarInfo) -> str:
    name = member.name
    if member.isdir() and name.endswith("/"):
        name = name[:-1]
    return check_entry_path(name)


def _checked_members(
    archive: tarfile.TarFile, limits: ExtractLimits, archive_bytes: int
) -> list[tuple[tarfile.TarInfo, str]]:
    """Every member, checked, before anything is written."""
    files: dict[str, tarfile.TarInfo] = {}
    directories: set[str] = set()
    members: list[tuple[tarfile.TarInfo, str]] = []
    total = 0
    count = 0
    budget = min(limits.max_total_bytes, limits.max_ratio * max(archive_bytes, 1))
    while (member := archive.next()) is not None:
        count += 1
        if count > limits.max_members:
            raise _refused()
        # On the header, before ``next()`` reads or skips this member's data.
        if member.size < 0 or member.size > limits.max_member_bytes:
            raise _refused()
        total += member.size
        if total > budget:
            raise _refused()
        path = _member_path(member)
        if member.isdir():
            if path in files or path in directories:
                raise _refused()
            directories.add(path)
            continue
        # ``isreg`` admits REGTYPE and AREGTYPE; CONTTYPE and GNU sparse files are refused.
        if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.issparse():
            raise _refused()
        if member.mode & _SPECIAL_BITS:
            raise _refused()
        if path in files or path in directories:
            raise _refused()
        files[path] = member
        members.append((member, path))
    # A file whose path is another file's parent cannot exist in a tree.
    for path in files:
        parts = path.split("/")
        for depth in range(1, len(parts)):
            if "/".join(parts[:depth]) in files:
                raise _refused()
    return members


def _write(archive: tarfile.TarFile, member: tarfile.TarInfo, dest: Path, path: str) -> None:
    target = dest.joinpath(*path.split("/"))
    parent = target.parent
    parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    # Every parent is a directory this call made: refuse if anything else stands there.
    probe = parent
    while probe != dest:
        if not stat.S_ISDIR(os.lstat(probe).st_mode):
            raise _refused()
        probe = probe.parent
    mode = 0o755 if member.mode & stat.S_IXUSR else 0o644
    source = archive.extractfile(member)
    if source is None:
        raise _refused()
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with source:
            remaining = member.size
            while remaining > 0 and (chunk := source.read(min(_CHUNK, remaining))):
                os.write(fd, chunk)
                remaining -= len(chunk)
        os.fchmod(fd, mode)  # the umask does not decide the executable bit
    finally:
        os.close(fd)


def safe_extract(archive: Path, dest: Path, *, limits: ExtractLimits = DEFAULT_LIMITS) -> Path:
    """Extract ``archive`` under ``dest``, which must not exist yet, and return ``dest``.

    ``package.entry_refused`` for any entry the module docstring lists, and for an archive past
    ``limits``; nothing is left behind when it is raised."""
    if os.path.lexists(dest):
        raise ValueError("dest must be a fresh path: extraction never writes into a directory")
    try:
        archive_bytes = os.stat(archive).st_size
        raw = archive.open("rb")
    except OSError:
        raise _refused() from None
    try:
        compressed = raw.read(2) == _GZIP_MAGIC
        raw.seek(0)
        inner: _Stream = gzip.GzipFile(fileobj=raw, mode="rb") if compressed else raw
        budget = min(limits.max_total_bytes, limits.max_ratio * max(archive_bytes, 1))
        bounded = _BoundedReader(inner, budget + limits.max_header_bytes, limits.max_read_bytes)
        opened = tarfile.open(fileobj=bounded, mode="r:")  # type: ignore[call-overload]
    except ApiError:
        raw.close()
        raise
    except (tarfile.TarError, OSError, EOFError):
        raw.close()
        raise _refused() from None
    dest.mkdir(mode=0o700)
    try:
        with opened:
            members = _checked_members(opened, limits, archive_bytes)
            for member, path in members:
                _write(opened, member, dest, path)
    except ApiError:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    except (tarfile.TarError, OSError, EOFError, UnicodeError):
        shutil.rmtree(dest, ignore_errors=True)
        raise _refused() from None
    finally:
        raw.close()
    os.chmod(dest, 0o755)
    return dest
