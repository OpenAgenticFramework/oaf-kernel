# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Safe extraction (ADR 0002 rule 1, ADR 0018 *Checks*): every refused entry kind, nothing left
behind, and only regular files with the executable bit decided by the archive."""

import gzip
import os
import stat
from pathlib import Path

import pytest

from oaf_kernel.errors import ApiError
from oaf_kernel.packages.extract import DEFAULT_LIMITS, ExtractLimits, safe_extract
from oaf_kernel.testing.m05_packages import Member, pack, sample_manifest, tree_members


def _refused(archive: Path, dest: Path, limits: ExtractLimits = DEFAULT_LIMITS) -> None:
    with pytest.raises(ApiError) as raised:
        safe_extract(archive, dest, limits=limits)
    assert raised.value.code == "package.entry_refused"
    assert not os.path.lexists(dest), "a refused archive leaves nothing behind"


@pytest.mark.parametrize("bad", ["symlink", "hardlink", "dotdot", "setuid", "non_nfc", "device"])
def test_extract_refuses(bad: str, golden: Path, tmp_path: Path):
    _refused(golden / f"{bad}.oafx", tmp_path / "out")


@pytest.mark.parametrize("bad", ["absolute", "fifo", "duplicate"])
def test_extract_refuses_more(bad: str, golden: Path, tmp_path: Path):
    _refused(golden / f"{bad}.oafx", tmp_path / "out")


def test_the_sample_extracts_regular_files_with_only_the_executable_bit(
    golden: Path, tmp_path: Path
):
    old = os.umask(0o000)
    try:
        tree = safe_extract(golden / "sample.oafx", tmp_path / "out")
    finally:
        os.umask(old)
    modes = {
        str(p.relative_to(tree)): stat.S_IMODE(p.lstat().st_mode)
        for p in tree.rglob("*")
        if p.is_file()
    }
    assert modes == {
        "oaf-extension.json": 0o644,
        "bin/start": 0o755,
        "wheels/acme_echo-1.0.0-py3-none-any.whl": 0o644,
    }
    assert not any(p.is_symlink() for p in tree.rglob("*"))


@pytest.mark.parametrize("mode", [0o2755, 0o1644])
def test_setgid_and_sticky_files_are_refused(mode: int, tmp_path: Path):
    archive = pack(tmp_path / "a.oafx", [Member("x", b"x", mode)])
    _refused(archive, tmp_path / "out")


@pytest.mark.parametrize("kind", ["blk", "dir_then_file", "file_then_dir", "file_under_file"])
def test_other_refusals(kind: str, tmp_path: Path):
    members = {
        "blk": [Member("disk", kind="blk")],
        "dir_then_file": [Member("d", kind="dir", mode=0o755), Member("d", b"x")],
        "file_then_dir": [Member("d", b"x"), Member("d", kind="dir", mode=0o755)],
        "file_under_file": [Member("f", b"x"), Member("f/g", b"y")],
    }[kind]
    _refused(pack(tmp_path / "a.oafx", members), tmp_path / "out")


def test_directory_entries_are_admitted(tmp_path: Path):
    archive = pack(tmp_path / "a.oafx", [Member("d/", kind="dir", mode=0o755), Member("d/f", b"x")])
    assert (safe_extract(archive, tmp_path / "out") / "d" / "f").read_bytes() == b"x"


def test_a_gzip_archive_is_read(tmp_path: Path):
    plain = pack(tmp_path / "a.tar", tree_members(sample_manifest()))
    compressed = tmp_path / "a.oafx"
    compressed.write_bytes(gzip.compress(plain.read_bytes(), mtime=0))
    assert (safe_extract(compressed, tmp_path / "out") / "bin" / "start").exists()


def test_an_unreadable_archive_is_refused(tmp_path: Path):
    junk = tmp_path / "junk.oafx"
    junk.write_bytes(b"this is not a tar archive at all" * 40)
    _refused(junk, tmp_path / "out")


def test_dest_must_be_fresh(golden: Path, tmp_path: Path):
    (tmp_path / "out").mkdir()
    with pytest.raises(ValueError):
        safe_extract(golden / "sample.oafx", tmp_path / "out")


# --- bounds ---------------------------------------------------------------------------------


def test_the_default_limits_admit_the_golden_sample(golden: Path, tmp_path: Path):
    assert DEFAULT_LIMITS == ExtractLimits()
    assert (DEFAULT_LIMITS.max_members, DEFAULT_LIMITS.max_ratio) == (10_000, 200)
    assert safe_extract(golden / "sample.oafx", tmp_path / "out", limits=DEFAULT_LIMITS)


def test_a_many_entry_archive_is_refused(tmp_path: Path):
    members = [Member(f"f/{i:05d}", b"") for i in range(DEFAULT_LIMITS.max_members + 1)]
    archive = pack(tmp_path / "many.oafx", members)
    _refused(archive, tmp_path / "out")
    # The control: one entry fewer is admitted.
    admitted = pack(tmp_path / "fewer.oafx", members[:-1])
    assert safe_extract(admitted, tmp_path / "ok")


def test_listing_stops_at_the_member_limit(tmp_path: Path, monkeypatch):
    import tarfile

    seen = 0
    real_next = tarfile.TarFile.next

    def counting_next(self):
        nonlocal seen
        seen += 1
        return real_next(self)

    monkeypatch.setattr(tarfile.TarFile, "next", counting_next)
    archive = pack(tmp_path / "many.oafx", [Member(f"f{i}", b"") for i in range(500)])
    _refused(archive, tmp_path / "out", ExtractLimits(max_members=10))
    # A few calls are tarfile's own (opening probes); nowhere near the 500 entries.
    assert seen <= 20, "the reader went on listing past the limit"


def test_a_high_ratio_archive_is_refused_before_anything_is_written(tmp_path: Path):
    # 16 MiB of zeros gzips to about 16 KiB: a ratio near 1,000, past the default 200.
    plain = pack(tmp_path / "bomb.tar", [Member("zeros", bytes(16 * 1024 * 1024))])
    bomb = tmp_path / "bomb.oafx"
    bomb.write_bytes(gzip.compress(plain.read_bytes(), mtime=0))
    plain.unlink()
    assert bomb.stat().st_size * DEFAULT_LIMITS.max_ratio < 16 * 1024 * 1024
    _refused(bomb, tmp_path / "out")


@pytest.mark.parametrize(
    "limits",
    [
        ExtractLimits(max_member_bytes=1023),
        ExtractLimits(max_total_bytes=2047),
    ],
)
def test_member_and_total_size_limits(limits: ExtractLimits, tmp_path: Path):
    archive = pack(tmp_path / "a.oafx", [Member("a", bytes(1024)), Member("b", bytes(1024))])
    _refused(archive, tmp_path / "out", limits)
    assert safe_extract(archive, tmp_path / "ok", limits=ExtractLimits())


def _pax_archive(path: Path, headers: list[int]) -> Path:
    """A gzip tar of empty files, each carrying a PAX ``comment`` record of the given size: the
    members declare 0 bytes, so only the stream bound can see the headers."""
    import io
    import tarfile

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for i, size in enumerate(headers):
            info = tarfile.TarInfo(f"f{i}")
            info.mtime = 0
            info.pax_headers = {"comment": "x" * size}
            tar.addfile(info, io.BytesIO(b""))
    path.write_bytes(gzip.compress(buffer.getvalue(), mtime=0))
    return path


def test_a_huge_pax_header_is_refused(tmp_path: Path):
    # 32 MiB of PAX comment gzips to about 32 KiB.
    archive = _pax_archive(tmp_path / "pax.oafx", [32 * 1024 * 1024])
    _refused(archive, tmp_path / "out")
    # Past the single-header cap even when the stream budget would allow it.
    roomy = ExtractLimits(max_header_bytes=1024 * 1024 * 1024)
    _refused(_pax_archive(tmp_path / "pax2.oafx", [2 * 1024 * 1024]), tmp_path / "out2", roomy)


def test_many_pax_headers_past_the_stream_budget_are_refused(tmp_path: Path):
    # Each header is under the single-read cap, but together they pass the stream budget.
    archive = _pax_archive(tmp_path / "pax.oafx", [900 * 1024] * 40)
    _refused(archive, tmp_path / "out")
    # The control: the same records fit when the header allowance does.
    roomy = ExtractLimits(max_header_bytes=256 * 1024 * 1024)
    assert safe_extract(archive, tmp_path / "ok", limits=roomy)


def test_bzip2_and_xz_archives_are_refused(tmp_path: Path):
    import bz2
    import lzma

    plain = pack(tmp_path / "a.tar", tree_members(sample_manifest())).read_bytes()
    for name, data in (("a.bz2", bz2.compress(plain)), ("a.xz", lzma.compress(plain))):
        archive = tmp_path / name
        archive.write_bytes(data)
        _refused(archive, tmp_path / f"out-{name}")
