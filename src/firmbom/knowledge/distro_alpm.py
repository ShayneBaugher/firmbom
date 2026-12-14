"""Arch Linux packages (``.pkg.tar.zst``, ``.pkg.tar.xz``, ``.pkg.tar.gz``): the learner for the known-file database.

An Arch package is a compressed tar. Its ``.PKGINFO`` names the package (``pkgname``), its version (``pkgver``,
which is ``[epoch:]version-release``), and its base package (``pkgbase``, the source). The files are the members
that do not start with a dot. The archive is read as a stream; nothing is unpacked to disk and no install script
is run. ``.PKGINFO`` may come after the files in the tar, so the file records are kept until the stream ends and
then written with the name the metadata gives.

The records have the same shape as :func:`firmbom.knowledge.known_files.learn_package` gives a .deb: ``type`` is ``alpm``.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import lzma
import re
import tarfile
from pathlib import Path
from typing import Any

MAX_MEMBERS = 500_000
_KV = re.compile(r"(?m)^([A-Za-z_][\w]*) = (.*)$")


def _open_stream(path: Path):
    """A binary stream of the decompressed tar of an Arch package. The caller closes it."""
    raw = open(path, "rb")
    name = path.name.lower()
    try:
        if name.endswith(".zst"):
            try:
                import zstandard
            except ImportError as e:  # pragma: no cover - the venv has it
                raise ValueError("zst package: the zstandard module is not installed") from e
            reader = zstandard.ZstdDecompressor(max_window_size=1 << 27).stream_reader(raw, read_across_frames=True)
            return _Closing(_Raw(reader), raw)
        if name.endswith(".xz"):
            return lzma.LZMAFile(raw, mode="rb")
        if name.endswith(".gz"):
            return gzip.GzipFile(fileobj=raw, mode="rb")
        if name.endswith(".tar"):
            return raw
    except Exception:
        raw.close()
        raise
    raw.close()
    raise ValueError("not an Arch package (.pkg.tar.zst, .pkg.tar.xz, .pkg.tar.gz or .pkg.tar)")


class _Raw(io.RawIOBase):
    def __init__(self, reader):
        self._reader = reader

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        data = self._reader.read(len(b))
        n = len(data)
        b[:n] = data
        return n


class _Closing(io.BufferedReader):
    """A buffered reader over a decompressor that also closes the package file under it."""

    def __init__(self, stream, under):
        super().__init__(stream)
        self._under = under

    def close(self) -> None:
        try:
            super().close()
        finally:
            self._under.close()


def pkginfo_entry(text: str) -> dict[str, str] | None:
    """The package record a .PKGINFO names: name, version, and the source (pkgbase) when it differs."""
    info = dict(_KV.findall(text))
    if not info.get("pkgname") or not info.get("pkgver"):
        return None
    entry = {"name": info["pkgname"], "version": info["pkgver"], "type": "alpm"}
    base = info.get("pkgbase", "")
    if base and base != info["pkgname"]:
        entry["source"] = base
    return entry


def learn_alpm(path: Path, db: dict[str, Any]) -> int:
    """Record the code files of one Arch package; the number of code files read. ValueError when the archive
    is not a tar, or names no .PKGINFO."""
    from . import known_files as kf

    path = Path(path)
    pending: list[tuple[str, int, str, str | None]] = []   # (sha256, mtime, file name, build id)
    links: list[tuple[str, str, int]] = []                  # (link key, the link's own name, mtime)
    info_text: str | None = None
    stream = _open_stream(path)
    try:
        with tarfile.open(fileobj=stream, mode="r|", ignore_zeros=True) as tf:
            count = 0
            for m in tf:
                count += 1
                if count > MAX_MEMBERS:
                    raise ValueError(f"more than {MAX_MEMBERS} members")
                name = m.name.removeprefix("./")
                if name == ".PKGINFO":
                    info_text = tf.extractfile(m).read(1 << 20).decode("utf-8", "replace")
                    continue
                if name.split("/", 1)[0].startswith(".") or m.isdir():
                    continue
                mt = int(m.mtime) if m.mtime > 0 else 0
                if m.issym():
                    links.append((kf.link_key(name, m.linkname), name, mt))
                    continue
                if not m.isfile() or m.size < kf.MIN_SCRIPT_SIZE:
                    continue
                fh = tf.extractfile(m)
                head = fh.read(8)
                if not kf.is_code(name, m.size, head=head):
                    continue
                h = hashlib.sha256(head)
                first = b""
                while True:
                    chunk = fh.read(1 << 20)
                    if not chunk:
                        break
                    if not first:
                        first = chunk
                    h.update(chunk)
                bid = kf.elf_build_id(head + first) if head.startswith(b"\x7fELF") else None
                pending.append((h.hexdigest(), mt, name.rsplit("/", 1)[-1], bid))
    finally:
        stream.close()
    if info_text is None:
        raise ValueError("no .PKGINFO in the package")
    entry = pkginfo_entry(info_text)
    if entry is None:
        raise ValueError(".PKGINFO names no package and version")
    files = db["files"]
    build_ids = db.setdefault("build_ids", {})
    link_db = db.setdefault("links", {})
    for sha, mt, base, bid in pending:
        kf._add(files, sha, dict(entry, mtime=mt) if mt else entry, base)
        if bid:
            kf._add(build_ids, bid, entry)
    for key, _name, mt in links:
        kf._add(link_db, key, dict(entry, mtime=mt) if mt else entry)
    return len(pending)
