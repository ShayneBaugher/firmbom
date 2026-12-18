"""Btrfs filesystems spread over several device files: the member hook that finds the devices of one filesystem.

``btrfs.py`` reads one device. A filesystem with several devices (RAID0, RAID1, RAID10, RAID1C3/C4, RAID5/6, a "single"
profile over more than one device) keeps its chunks on all of them, and the members of a container have no device
names. The engine's member hook (``Engine._sibling_entries``; the model is ``fs7_zfsset.join_entries``) therefore looks
at the members of one directory, reads the btrfs superblock of each (magic ``_BHRfS_M`` at 64 KiB, the superblock's own
address field, the checksum of its first 4 KiB when the checksum type is one of crc32c, sha256 or blake2b), groups the
files by ``fsid`` and, for every filesystem that states more than one device (``num_devices``) and has two or more files
present, writes one member ``<label>.btrfsset`` (``btrfs-<fsid prefix>.btrfsset`` when the label is empty or taken):
an envelope, ``FBBTRSET``, u32 version (1), u32 file count, count x u64 file length, then the files byte for byte. The
files themselves stay. Files are written in the order of their member path; the reader (``fs11_btrfsset``) tells the
devices apart by the ``devid`` in each superblock, so the order carries no meaning, and two files claiming one ``devid``
are both put in (the reader keeps the newer generation). A filesystem with one device file present is left to
``btrfs.py``, which names it as one device of an N-device filesystem.

Layout of the superblock (btrfs on-disk format, https://btrfs.readthedocs.io/en/latest/dev/On-disk-format.html): csum
at 0 (32 bytes), fsid at 32, bytenr at 48 (= 0x10000 for the first copy), magic at 64, generation at 72, num_devices at
136, csum_type at 196, dev_item.devid at 201, label at 299 (256 bytes). The checksum is over bytes 32..4096.
"""

from __future__ import annotations

import hashlib
import os
import struct
import tempfile
from pathlib import Path
from typing import Callable

from ..base import Entry, read_at

MAGIC = b"FBBTRSET"
HEAD = 16
MAX_PARTS = 64
MIN_DEV = 1 << 20
MAX_CANDIDATES = 4096
SB_OFF = 0x10000
SB_SIZE = 4096
SB_MAGIC = b"_BHRfS_M"


def _crc32c_table() -> list[int]:
    out = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        out.append(c)
    return out


_TABLE = _crc32c_table()


def crc32c(data: bytes, seed: int = 0) -> int:
    """CRC-32C (Castagnoli): initial value and final xor 0xFFFFFFFF, the value btrfs stores little endian."""
    c = seed ^ 0xFFFFFFFF
    for b in data:
        c = _TABLE[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def _checksum_ok(sb: bytes) -> bool:
    ctype = struct.unpack_from("<H", sb, 196)[0]
    body = sb[32:SB_SIZE]
    if ctype == 0:
        return struct.pack("<I", crc32c(body)) == sb[:4] and sb[4:32] == b"\0" * 28
    if ctype == 2:
        return hashlib.sha256(body).digest() == sb[:32]
    if ctype == 3:
        return hashlib.blake2b(body, digest_size=32).digest() == sb[:32]
    return True  # xxhash64 (and unknown types): the magic and the address field decide


def superblock(f) -> tuple[bytes, int, int, int, str] | None:
    """(fsid, devid, num_devices, generation, label) of an open device file whose first superblock is valid."""
    sb = read_at(f, SB_OFF, SB_SIZE)
    if len(sb) < SB_SIZE or sb[64:72] != SB_MAGIC or struct.unpack_from("<Q", sb, 48)[0] != SB_OFF:
        return None
    if not _checksum_ok(sb):
        return None
    generation, = struct.unpack_from("<Q", sb, 72)
    num, = struct.unpack_from("<Q", sb, 136)
    devid, = struct.unpack_from("<Q", sb, 201)
    label = sb[299:555].split(b"\0", 1)[0].decode("utf-8", "replace")
    return bytes(sb[32:48]), devid, num, generation, label


def _safe(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in name)[:64]


def join_entries(entries: list[Entry], blob_path: Callable[[str], Path], store, max_bytes: int | None = None,
                 ) -> tuple[list[Entry], list[str]]:
    """One ``<label>.btrfsset`` member for every btrfs filesystem of which a directory holds two or more device files
    and whose superblock names more than one device."""
    by_dir: dict[str, list[Entry]] = {}
    for e in entries:
        if e.kind == "file" and e.sha256 and (e.size or 0) >= MIN_DEV:
            by_dir.setdefault(e.rel.rpartition("/")[0], []).append(e)
    new: list[Entry] = []
    warns: list[str] = []
    taken = {e.rel for e in entries}
    scanned = 0
    for d in sorted(by_dir):
        sets: dict[bytes, dict] = {}
        for e in sorted(by_dir[d], key=lambda x: x.rel):
            if scanned >= MAX_CANDIDATES:
                break
            try:
                with open(blob_path(e.sha256), "rb") as f:
                    if read_at(f, SB_OFF + 64, 8) != SB_MAGIC:
                        continue
                    scanned += 1
                    info = superblock(f)
            except (OSError, ValueError, struct.error):
                continue
            if info is None:
                continue
            fsid, devid, num, _gen, label = info
            g = sets.setdefault(fsid, {"label": label, "num": 0, "files": []})
            g["num"] = max(g["num"], num)
            g["files"].append((devid, e))
        pre = f"{d}/" if d else ""
        for fsid, g in sorted(sets.items()):
            if g["num"] < 2 or len(g["files"]) < 2:
                continue
            parts = [e for _devid, e in sorted(g["files"], key=lambda t: t[1].rel)][:MAX_PARTS]
            stem = _safe(g["label"])
            rel = f"{pre}{stem}.btrfsset" if stem else f"{pre}btrfs-{fsid.hex()[:8]}.btrfsset"
            if rel in taken:
                rel = f"{pre}btrfs-{fsid.hex()[:8]}.btrfsset"
            if rel in taken:
                continue
            total = sum(p.size or 0 for p in parts)
            if max_bytes is not None and total > max_bytes:
                warns.append(f"{rel}: filesystem not joined: {total} bytes exceed the budget {max_bytes}")
                continue
            ids = sorted(devid for devid, _e in g["files"])
            if len(set(ids)) < len(ids):
                warns.append(f"{rel}: two files claim one btrfs device id; the newer generation is read")
            sha, size = _write(parts, blob_path, store)
            for p in parts:
                p.meta["set_member_of"] = rel
            new.append(Entry(rel, "file", sha256=sha, size=size,
                             meta={"joined_from": [p.rel for p in parts], "split_kind": "btrfs"}))
            taken.add(rel)
    return new, warns


def _write(parts: list[Entry], blob_path, store) -> tuple[str, int]:
    paths = [blob_path(p.sha256) for p in parts]
    sizes = [p.stat().st_size for p in paths]
    fd, tmp = tempfile.mkstemp(dir=store.tmp)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(MAGIC + struct.pack("<II", 1, len(paths)) + b"".join(struct.pack("<Q", s) for s in sizes))
            for p in paths:
                with open(p, "rb") as f:
                    while True:
                        chunk = f.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
        with open(tmp, "rb") as f:
            return store.put_stream(f)
    finally:
        Path(tmp).unlink(missing_ok=True)
