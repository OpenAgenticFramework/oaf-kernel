# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The identity digest (ADR 0002 rule 1): independent of archive order and umask, sensitive to
every byte, path and executable bit, and refusing every entry the rule refuses."""

import os
from pathlib import Path

import pytest

from oaf_kernel.errors import ApiError
from oaf_kernel.packages.extract import safe_extract
from oaf_kernel.packages.identity import check_entry_path, entries_digest, identity_digest
from oaf_kernel.testing.m05_packages import pack, sample_manifest, tree_members, write_tree

#: The golden sample's identity. Pinned so a change to the serialisation, which would change
#: every installed package's identity, cannot pass unnoticed.
SAMPLE_IDENTITY = "sha256:aba1e1940ad7589b2030ba442e822a062e3e1156196c540fafd1da7c305fe258"


def _refused(call, *args) -> None:
    with pytest.raises(ApiError) as raised:
        call(*args)
    assert raised.value.code == "package.entry_refused"
    assert raised.value.status == 400


def _write(root: Path, files: list[tuple[str, bytes, int]]) -> Path:
    root.mkdir()
    for path, data, mode in files:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(mode)
    return root


def test_identity_digest_independent_of_archive_order_and_umask(golden: Path, tmp_path: Path):
    files = [("a.txt", b"a", 0o644), ("bin/run", b"#!", 0o755), ("z/y.txt", b"y", 0o644)]
    loose = [("z/y.txt", b"y", 0o600), ("bin/run", b"#!", 0o700), ("a.txt", b"a", 0o640)]
    first = identity_digest(_write(tmp_path / "one", files))
    assert identity_digest(_write(tmp_path / "two", loose)) == first
    # The golden archive, and the same members packed in reverse order, give one identity.
    members = tree_members(sample_manifest())
    reversed_archive = pack(tmp_path / "reversed.oafx", list(reversed(members)))
    old_umask = os.umask(0o077)
    try:
        a = identity_digest(safe_extract(golden / "sample.oafx", tmp_path / "a"))
        b = identity_digest(safe_extract(reversed_archive, tmp_path / "b"))
    finally:
        os.umask(old_umask)
    assert a == b == SAMPLE_IDENTITY
    assert identity_digest(write_tree(tmp_path / "tree", sample_manifest())) == SAMPLE_IDENTITY


def test_identity_covers_bytes_paths_and_the_executable_bit(tmp_path: Path):
    base = [("a.txt", b"a", 0o644), ("bin/run", b"#!", 0o755)]
    digest = identity_digest(_write(tmp_path / "base", base))
    variants = {
        "byte": [("a.txt", b"b", 0o644), ("bin/run", b"#!", 0o755)],
        "path": [("b.txt", b"a", 0o644), ("bin/run", b"#!", 0o755)],
        "exec": [("a.txt", b"a", 0o644), ("bin/run", b"#!", 0o644)],
        "extra": [*base, ("c.txt", b"", 0o644)],
    }
    for name, files in variants.items():
        assert identity_digest(_write(tmp_path / name, files)) != digest, name


def test_entries_digest_is_the_sorted_json_array():
    import hashlib

    entries = [("b", "-", "0" * 64), ("a", "x", "1" * 64)]
    body = '[["a","x","' + "1" * 64 + '"],["b","-","' + "0" * 64 + '"]]'
    assert entries_digest(entries) == "sha256:" + hashlib.sha256(body.encode()).hexdigest()
    _refused(entries_digest, [("a", "-", "0" * 64), ("a", "x", "1" * 64)])


@pytest.mark.parametrize(
    "path",
    ["", "/abs", "a//b", "./a", "a/./b", "a/..", "../a", "a\\b", "a\x00b", "café"],
)
def test_check_entry_path_refuses(path: str):
    _refused(check_entry_path, path)


def test_check_entry_path_admits_plain_nfc_paths():
    assert check_entry_path("wheels/café-1.0.whl") == "wheels/café-1.0.whl"


def test_tree_refuses_a_symlink(tmp_path: Path):
    root = _write(tmp_path / "t", [("a.txt", b"a", 0o644)])
    (root / "link").symlink_to("a.txt")
    _refused(identity_digest, root)


def test_tree_refuses_a_symlinked_directory_and_a_symlinked_root(tmp_path: Path):
    root = _write(tmp_path / "t", [("a.txt", b"a", 0o644)])
    (root / "d").symlink_to(tmp_path)
    _refused(identity_digest, root)
    real = _write(tmp_path / "real", [("a.txt", b"a", 0o644)])
    (tmp_path / "alias").symlink_to(real)
    _refused(identity_digest, tmp_path / "alias")


def test_tree_refuses_a_hardlink(tmp_path: Path):
    root = _write(tmp_path / "t", [("a.txt", b"a", 0o644)])
    os.link(root / "a.txt", root / "b.txt")
    _refused(identity_digest, root)


def test_tree_refuses_a_fifo(tmp_path: Path):
    root = _write(tmp_path / "t", [("a.txt", b"a", 0o644)])
    os.mkfifo(root / "pipe")
    _refused(identity_digest, root)


@pytest.mark.parametrize("bits", [0o4000, 0o2000, 0o1000])
def test_tree_refuses_setuid_setgid_and_sticky_files(tmp_path: Path, bits: int):
    root = _write(tmp_path / "t", [("a.txt", b"a", 0o644)])
    os.chmod(root / "a.txt", 0o755 | bits)
    assert os.stat(root / "a.txt").st_mode & bits  # the plant took
    _refused(identity_digest, root)


def test_tree_refuses_a_non_nfc_name(tmp_path: Path):
    root = _write(tmp_path / "t", [("a.txt", b"a", 0o644)])
    (root / "café.txt").write_bytes(b"x")
    _refused(identity_digest, root)


def test_a_missing_tree_is_refused(tmp_path: Path):
    _refused(identity_digest, tmp_path / "absent")
