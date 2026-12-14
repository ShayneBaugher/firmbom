"""RPM packages (Fedora, openSUSE): the header and payload readers, and the learner for the known-file database.

An RPM is a lead (96 bytes), a signature header (padded to 8 bytes), the main header (its tags name the package,
its version, its release, and the compressor of the payload), and the payload: a cpio archive (``newc`` format) in
the stated compression (gzip, xz/lzma, bzip2 or zstd). Everything is read as a stream here; nothing is unpacked to
disk and no package script is run. The package is untrusted data: sizes and counts are capped, and a malformed
header raises ValueError.

The learner records the code files of one package exactly as :func:`firmbom.knowledge.known_files.learn_package` does for
.deb files (``firmbom-known-files/1``): ``type`` is ``rpm``, ``version`` is ``[epoch:]version-release`` (the
form an RPM tracker names), ``source`` is the source RPM's name when it differs.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import struct
from pathlib import Path
from typing import Any, Iterator

MAGIC_LEAD = b"\xed\xab\xee\xdb"
MAGIC_HEADER = b"\x8e\xad\xe8\x01"
LEAD_LEN = 96
MAX_INDEX = 1 << 16          # entries in one header
MAX_HEADER_DATA = 1 << 28    # bytes of one header's data area
MAX_NAME = 1 << 16           # one cpio member name
MAX_MEMBERS = 500_000

TAG_NAME = 1000
TAG_VERSION = 1001
TAG_RELEASE = 1002
TAG_EPOCH = 1003
TAG_ARCH = 1022
TAG_SOURCERPM = 1044
TAG_PAYLOADFORMAT = 1124
TAG_PAYLOADCOMPRESSOR = 1125

_S_IFMT = 0o170000
_S_IFREG = 0o100000
_S_IFLNK = 0o120000
_CPIO_MAGICS = (b"070701", b"070702")


def _align8(n: int) -> int:
    return (n + 7) & ~7


def _read_exact(f, n: int) -> bytes:
    data = f.read(n)
    if len(data) != n:
        raise ValueError("the package ends inside a header or archive member")
    return data


class Header:
    """One RPM header: its tags (tag -> (type, offset, count)) and its data area."""

    def __init__(self, tags: dict[int, tuple[int, int, int]], data: bytes, end: int):
        self.tags, self.data, self.end = tags, data, end

    def value(self, tag: int) -> Any:
        t = self.tags.get(tag)
        if t is None:
            return None
        typ, off, cnt = t
        d = self.data
        if typ in (6, 9):                      # STRING, I18NSTRING
            stop = d.find(b"\0", off)
            if stop < 0:
                raise ValueError("unterminated string in a header")
            return d[off:stop].decode("utf-8", "replace")
        if typ == 8:                           # STRING_ARRAY
            out, pos = [], off
            for _ in range(cnt):
                stop = d.find(b"\0", pos)
                if stop < 0:
                    raise ValueError("unterminated string array in a header")
                out.append(d[pos:stop].decode("utf-8", "replace"))
                pos = stop + 1
            return out
        if typ == 4:                           # INT32
            return list(struct.unpack_from(f">{cnt}I", d, off))
        if typ == 3:                           # INT16
            return list(struct.unpack_from(f">{cnt}H", d, off))
        if typ == 5:                           # INT64
            return list(struct.unpack_from(f">{cnt}Q", d, off))
        if typ == 7:                           # BIN
            return d[off:off + cnt]
        raise ValueError(f"unsupported header value type {typ}")


def read_header(f, pos: int) -> Header:
    f.seek(pos)
    lead = f.read(16)
    if len(lead) < 16 or lead[:4] != MAGIC_HEADER:
        raise ValueError("no RPM header at this offset")
    nindex, hsize = struct.unpack(">II", lead[8:16])
    if nindex > MAX_INDEX or hsize > MAX_HEADER_DATA:
        raise ValueError("RPM header larger than any package has")
    index = _read_exact(f, 16 * nindex)
    data = _read_exact(f, hsize)
    tags = {}
    for i in range(nindex):
        tag, typ, off, cnt = struct.unpack_from(">IIII", index, 16 * i)
        if off > hsize:
            raise ValueError("header entry points past its data")
        tags[tag] = (typ, off, cnt)
    return Header(tags, data, pos + 16 + 16 * nindex + hsize)


def read_package_header(path: Path) -> tuple[Header, int]:
    """The main header of an RPM file and the offset at which its payload starts."""
    with open(path, "rb") as f:
        if _read_exact(f, 4) != MAGIC_LEAD:
            raise ValueError("not an RPM file (no lead)")
        f.seek(LEAD_LEN)
        sig = read_header(f, LEAD_LEN)
        main_pos = _align8(sig.end)
        main = read_header(f, main_pos)
    return main, main.end


def open_payload(path: Path, offset: int, compressor: str):
    """A binary stream of the decompressed payload (cpio), starting at ``offset``. The caller closes it."""
    raw = open(path, "rb")
    raw.seek(offset)
    name = (compressor or "gzip").lower()
    if name == "gzip":
        return gzip.GzipFile(fileobj=raw, mode="rb")
    if name in ("xz", "lzma"):
        return lzma.LZMAFile(raw, mode="rb")
    if name == "bzip2":
        return bz2.BZ2File(raw, mode="rb")
    if name == "zstd":
        try:
            import zstandard
        except ImportError as e:  # pragma: no cover - the venv has it
            raw.close()
            raise ValueError("zstd payload: the zstandard module is not installed") from e
        reader = zstandard.ZstdDecompressor(max_window_size=1 << 27).stream_reader(raw, read_across_frames=True)
        return io.BufferedReader(_ZstdStream(reader, raw))
    raw.close()
    raise ValueError(f"payload compressor {compressor!r} is not supported")


class _ZstdStream(io.RawIOBase):
    """Closes the underlying file with the zstd reader."""

    def __init__(self, reader, raw):
        self._reader, self._raw = reader, raw

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        data = self._reader.read(len(b))
        n = len(data)
        b[:n] = data
        return n

    def close(self) -> None:
        try:
            self._reader.close()
        finally:
            self._raw.close()
            super().close()


class CpioEntry:
    """One member of a cpio archive: its header fields and a bounded reader of its data."""

    def __init__(self, stream, name: str, mode: int, mtime: int, size: int):
        self.name, self.mode, self.mtime, self.size = name, mode, mtime, size
        self._stream, self._left = stream, size

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0 or n > self._left:
            n = self._left
        data = _read_exact(self._stream, n) if n else b""
        self._left -= n
        return data

    def drain(self) -> None:
        while self._left > 0:
            self.read(min(self._left, 1 << 20))


def iter_cpio(stream) -> Iterator[CpioEntry]:
    """The members of a newc cpio stream, in order. Each entry must be read or drained before the next one."""
    count = 0
    while True:
        hdr = _read_exact(stream, 110)
        if hdr[:6] not in _CPIO_MAGICS:
            raise ValueError("payload is not a newc cpio archive")
        f = [int(hdr[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        mode, mtime, filesize, namesize = f[1], f[5], f[6], f[11]
        if namesize == 0 or namesize > MAX_NAME:
            raise ValueError("cpio member name length out of range")
        name = _read_exact(stream, namesize)[:-1].decode("utf-8", "replace")
        _read_exact(stream, (4 - (110 + namesize) % 4) % 4)
        if name == "TRAILER!!!":
            return
        count += 1
        if count > MAX_MEMBERS:
            raise ValueError(f"more than {MAX_MEMBERS} members")
        entry = CpioEntry(stream, name, mode, mtime, filesize)
        yield entry
        entry.drain()
        _read_exact(stream, (4 - filesize % 4) % 4)


def norm_path(name: str) -> str:
    """A cpio member name as an installed path: no leading './' or '/'."""
    n = name
    while n.startswith("./"):
        n = n[2:]
    return n.lstrip("/")


def package_identity(main: Header) -> dict[str, str]:
    name = main.value(TAG_NAME) or ""
    version = main.value(TAG_VERSION) or ""
    release = main.value(TAG_RELEASE) or ""
    epoch = main.value(TAG_EPOCH)
    ev = f"{epoch[0]}:" if epoch and epoch[0] else ""
    srpm = main.value(TAG_SOURCERPM) or ""
    source = ""
    if srpm.endswith(".src.rpm"):
        base = srpm[:-len(".src.rpm")]
        source = base.rsplit("-", 2)[0] if base.count("-") >= 2 else ""
    return {"name": name, "version": f"{ev}{version}-{release}", "arch": main.value(TAG_ARCH) or "",
            "source": source, "source_version": f"{version}-{release}"}


def learn_rpm(path: Path, db: dict[str, Any]) -> int:
    """Record the code files of one RPM for the package its header names; the number of code files read."""
    from . import known_files as kf

    path = Path(path)
    main, payload_at = read_package_header(path)
    ident = package_identity(main)
    if not ident["name"] or not ident["version"].split("-", 1)[0]:
        raise ValueError("RPM header names no package and version")
    if (main.value(TAG_PAYLOADFORMAT) or "cpio") != "cpio":
        raise ValueError("RPM payload is not cpio")
    compressor = main.value(TAG_PAYLOADCOMPRESSOR) or "gzip"
    entry = {"name": ident["name"], "version": ident["version"], "type": "rpm"}
    if ident["source"] and ident["source"] != ident["name"]:
        entry["source"] = ident["source"]
    files = db["files"]
    build_ids = db.setdefault("build_ids", {})
    links = db.setdefault("links", {})
    learned = 0
    stream = open_payload(path, payload_at, compressor)
    try:
        for m in iter_cpio(stream):
            name = norm_path(m.name)
            if not name or (m.mode & _S_IFMT) not in (_S_IFREG, _S_IFLNK):
                m.drain()
                continue
            stamped = dict(entry, mtime=int(m.mtime)) if m.mtime > 0 else entry
            if m.mode & _S_IFMT == _S_IFLNK:
                target = m.read(min(m.size, 4096)).decode("utf-8", "replace")
                kf._add(links, kf.link_key(name, target), stamped)
                continue
            if m.size < kf.MIN_SCRIPT_SIZE:
                m.drain()
                continue
            head = m.read(8)
            if not kf.is_code(name, m.size, head=head):
                m.drain()
                continue
            h = hashlib.sha256(head)
            first = b""
            while True:
                chunk = m.read(1 << 20)
                if not chunk:
                    break
                if not first:
                    first = chunk
                h.update(chunk)
            kf._add(files, h.hexdigest(), stamped, name.rsplit("/", 1)[-1])
            if head.startswith(b"\x7fELF"):
                bid = kf.elf_build_id(head + first)
                if bid:
                    kf._add(build_ids, bid, entry)
            learned += 1
    finally:
        stream.close()
    return learned
