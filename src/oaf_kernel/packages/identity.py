# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An extension package's identity digest (ADR 0002 rule 1).

A package is a directory tree of ``oaf-extension.json`` and its payload. Its identity is
``sha256:`` over the sorted list of ``(path, x|-, file digest)`` entries, so it does not depend on
how the tree was archived, on the order files were written, or on the umask they were written
under:

- **file mode** is the owner's executable bit only (``x`` or ``-``); a file with setuid, setgid or
  sticky set is refused, every other permission bit is ignored;
- **paths** are relative, UTF-8 in Unicode NFC (a path not already in NFC is refused), ``/``
  separated, with no empty, ``.`` or ``..`` segment;
- **entries are sorted by the byte order** of their UTF-8 paths;
- **only regular files** count, and anything else is refused: a symlink, a hardlink (a regular file
  with more than one link), a device, a FIFO, a socket.

Every refusal is ``ApiError("package.entry_refused")`` and never echoes the path: a path is
package content, which the platform does not trust.

**The serialisation** (the contract names the entries, not their bytes; worker ruling): the
digest is SHA-256 over the compact JSON array ``[[path, "x"|"-", "<64 hex>"], …]`` in that order,
UTF-8, no whitespace, non-ASCII characters written as themselves. JSON quoting makes every path
unambiguous, a newline in a name included, where a line-per-entry text would not be.
"""

import hashlib
import json
import os
import stat
import unicodedata
from pathlib import Path

from oaf_kernel.errors import ApiError

__all__ = [
    "ENTRY_REFUSED",
    "Entry",
    "check_entry_path",
    "entries_digest",
    "identity_digest",
    "tree_entries",
]

ENTRY_REFUSED = "package.entry_refused"
#: One entry: the relative path, ``"x"`` or ``"-"``, and the file's SHA-256 in lowercase hex.
Entry = tuple[str, str, str]
_SPECIAL_BITS = stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX
_CHUNK = 1 << 16


def _refused() -> ApiError:
    return ApiError(ENTRY_REFUSED, status=400)


def check_entry_path(path: str) -> str:
    """``path`` if it is a valid package path, else ``package.entry_refused``.

    Relative, ``/`` separated, already NFC, no empty, ``.`` or ``..`` segment, and no NUL or
    backslash (a backslash is a separator on another platform, so a name holding one could mean
    two different trees)."""
    if not path or path.startswith("/") or "\x00" in path or "\\" in path:
        raise _refused()
    if unicodedata.normalize("NFC", path) != path:
        raise _refused()
    if any(segment in ("", ".", "..") for segment in path.split("/")):
        raise _refused()
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate: a name that was not UTF-8 on disk
        raise _refused() from None
    return path


def entries_digest(entries: list[Entry]) -> str:
    """``sha256:<hex>`` of ``entries``, sorted here by the UTF-8 bytes of each path. Two entries
    with one path are refused: a tree cannot hold them, so an archive that does is not a tree."""
    ordered = sorted(entries, key=lambda e: e[0].encode("utf-8"))
    paths = [e[0] for e in ordered]
    if len(set(paths)) != len(paths):
        raise _refused()
    for path, mode, digest in ordered:
        check_entry_path(path)
        if mode not in ("x", "-") or len(digest) != 64:
            raise ValueError("an entry is (path, 'x' or '-', 64 lowercase hex)")
    body = json.dumps([list(e) for e in ordered], ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()


def _file_entry(path: Path, relative: str) -> Entry:
    # O_NOFOLLOW: a file swapped for a symlink between the walk and the read is refused, not
    # followed. The checks are repeated on the open descriptor, which is what is actually read.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        raise _refused() from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & _SPECIAL_BITS:
            raise _refused()
        digest = hashlib.sha256()
        while chunk := os.read(fd, _CHUNK):
            digest.update(chunk)
    finally:
        os.close(fd)
    mode = "x" if info.st_mode & stat.S_IXUSR else "-"
    return (relative, mode, digest.hexdigest())


def tree_entries(tree: Path) -> list[Entry]:
    """Every regular file under ``tree`` as an ``Entry``, refusing anything ADR 0002 rule 1
    refuses. ``tree`` itself must be a real directory, not a link to one."""
    try:
        root = os.lstat(tree)
    except OSError:
        raise _refused() from None
    if not stat.S_ISDIR(root.st_mode):
        raise _refused()
    entries: list[Entry] = []
    pending: list[tuple[Path, str]] = [(tree, "")]
    while pending:
        directory, prefix = pending.pop()
        with os.scandir(directory) as listing:
            children = list(listing)
        for child in children:
            name = os.fsdecode(child.name)
            relative = check_entry_path(f"{prefix}{name}")
            info = child.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                pending.append((Path(child.path), f"{relative}/"))
            elif stat.S_ISREG(info.st_mode):
                if info.st_nlink != 1 or info.st_mode & _SPECIAL_BITS:
                    raise _refused()
                entries.append(_file_entry(Path(child.path), relative))
            else:  # symlink, device, FIFO, socket, anything else
                raise _refused()
    return entries


def identity_digest(tree: Path) -> str:
    """The package identity of ``tree``: ``sha256:<64 hex>`` (ADR 0002 rule 1)."""
    return entries_digest(tree_entries(tree))
