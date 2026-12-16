"""YAFFS (version 1) images: 512-byte chunks, each followed by a 16-byte spare area (``mkyaffsimage`` output, NAND dumps).

Layout (what the yaffs2 handler in ``fs_b.py`` does not read: it expects the 16-byte tags2 of yaffs2):

* chunk i sits at ``i * 528``: 512 data bytes then a 16-byte spare area. The spare area is the ``yaffs_Spare`` of the
  YAFFS 1 sources (``yaffs_guts.h``): tag bytes 0-3 at spare[0:4], page status at spare[4] (0 = chunk deleted), block
  status at spare[5] (not 0xff = bad block), tag bytes 4-5 at spare[6:8], ECC at spare[8:11], tag bytes 6-7 at
  spare[11:13], ECC at spare[13:16]. The eight tag bytes are the two 32-bit words of ``yaffs_PackedTags1``: chunkId
  (20 bits), serial number (2), byte count (10), then object id (18), tag ECC (12), unused (2). Fields are allocated from
  the low bit in little-endian images and from the high bit in big-endian images; a word is read in the image's byte
  order. chunkId 0 marks an object header chunk (byte count 0x3ff), chunkId n >= 1 holds bytes (n-1)*512.. of a file.
* object header (the data bytes of a header chunk): type u32 (1 file, 2 symlink, 3 directory, 4 hard link, 5 special),
  parent object id u32, unused checksum 0xffff, name (NUL terminated, from offset 10), mode u32 at 268, uid, gid,
  atime, mtime, ctime, file size u32 at 292, equivalent object id u32 at 296 (hard links), alias (symlink target) at 300.
  Object 1 is the root directory; 3 and 4 are the unlinked and deleted pseudo directories (their children are gone).
* when two non-deleted chunks carry the same (object, chunk id) the one whose serial number is one ahead (mod 4) is
  the newer; with equal or unrelated serials the later chunk wins.

Sources: the YAFFS 1 layout as implemented by the open yaffs2 source tree (``yaffs_guts.h``, ``yaffs_packedtags1.h``,
``utils/mkyaffsimage.c``) and the unblob project's yaffs parser (MIT), read to confirm the byte positions; no code copied.
Verified on a ``mkyaffsimage`` image and on images written by other tools (see docs/lanes/fs3.md).

Closed: yaffs1 images with other chunk sizes (1024-byte chunks of later experimental builds), and NAND dumps whose spare
area has been rewritten by a different ECC layout (the tags are then not at the positions above and the probe fails).
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, LimitExceeded, Match, NotThisFormat

CHUNK = 512
SPARE = 16
STRIDE = CHUNK + SPARE
HDR_TAG_BYTES = 0x3FF
MAX_OBJECTS = 1 << 20
MAX_DEPTH = 256
PROBE_CHUNKS = 32
CLIP_SLACK = 1 << 20

_ROOT_LE = b"\x03\x00\x00\x00\x01\x00\x00\x00\xff\xff"
_ROOT_BE = b"\x00\x00\x00\x03\x00\x00\x00\x01\xff\xff"
_TYPES = {1: "file", 2: "symlink", 3: "dir", 4: "hardlink", 5: "special"}


def _tags(spare: bytes, be: bool) -> tuple[int, int, int, int, int]:
    """(chunk id, serial, byte count, object id, page status) from a 16-byte spare area."""
    order = "big" if be else "little"
    w0 = int.from_bytes(spare[0:4], order)
    w1 = int.from_bytes(spare[6:8] + spare[11:13], order)
    if be:
        return w0 >> 12, (w0 >> 10) & 3, w0 & 0x3FF, w1 >> 14, spare[4]
    return w0 & 0xFFFFF, (w0 >> 20) & 3, w0 >> 22, w1 & 0x3FFFF, spare[4]


def _header(page: bytes, be: bool) -> dict | None:
    e = ">" if be else "<"
    otype, parent, chk = struct.unpack_from(e + "IIH", page, 0)
    if otype not in _TYPES or chk != 0xFFFF or not 0 < parent < MAX_OBJECTS:
        return None
    raw = page[10:268]
    nul = raw.find(b"\x00")
    name = raw if nul < 0 else raw[:nul]
    mode, _uid, _gid, _atime, mtime, _ctime, size, equiv = struct.unpack_from(e + "8I", page, 268)
    alias = page[300:460]
    anul = alias.find(b"\x00")
    return {"type": _TYPES[otype], "parent": parent, "name": name, "mode": mode & 0o7777, "mtime": mtime,
            "size": size, "equiv": equiv, "alias": alias if anul < 0 else alias[:anul]}


def _newer(old: tuple[int, int], new: tuple[int, int]) -> bool:
    """True when ``new`` (serial, position) replaces ``old``: one serial ahead (mod 4), else the later chunk."""
    diff = (new[0] - old[0]) & 3
    if diff == 1:
        return True
    if diff == 3:
        return False
    return new[1] > old[1]


class Yaffs1(Handler):
    name = "yaffs1"
    fmt = "yaffs1"
    magics = [(0, _ROOT_LE), (0, _ROOT_BE)]
    is_filesystem = True
    isolate = True
    carvable = False
    priority = 41  # above yaffs2 (40): its probe does not accept 528-byte strides, but this one is the stricter

    def probe(self, f, offset, size):
        f.seek(offset)
        first = f.read(STRIDE)
        if len(first) < STRIDE or size - offset < 2 * STRIDE:
            return None
        if first[:10] == _ROOT_LE:
            be = False
        elif first[:10] == _ROOT_BE:
            be = True
        else:
            return None
        cid, serial, count, obj, status = _tags(first[CHUNK:], be)
        if (cid, serial, obj, count) != (0, 0, 1, HDR_TAG_BYTES) or status == 0:
            return None
        if _header(first[:CHUNK], be) is None:
            return None
        headers = {1}
        valid = 0
        n = min(PROBE_CHUNKS, (size - offset) // STRIDE)
        for i in range(1, n):
            chunk = f.read(STRIDE)
            if len(chunk) < STRIDE:
                break
            cid, serial, count, obj, status = _tags(chunk[CHUNK:], be)
            if status != 0xFF or not 0 < obj < MAX_OBJECTS:
                continue
            if cid == 0:
                if count == HDR_TAG_BYTES and _header(chunk[:CHUNK], be) is not None:
                    headers.add(obj)
                    valid += 1
            elif obj in headers and 0 < count <= CHUNK:
                valid += 1
        if valid < 1:
            return None
        return self.match(offset, None, endian="big" if be else "little")

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        be = m.info["endian"] == "big"
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            n_chunks = (end - offset) // STRIDE
            ctx.meta["yaffs1"] = {"endian": m.info["endian"], "chunks": n_chunks}
            headers, datas, stats = self._scan(f, offset, n_chunks, be, ctx)
            if stats["bad"]:
                ctx.warn(f"yaffs1: {stats['bad']} chunks in bad blocks skipped")
            if len(headers) > 1 and 1 not in headers:
                raise NotThisFormat("yaffs1: no root directory")
            self._walk(f, offset, headers, datas, ctx)
        ctx.consumed = n_chunks * STRIDE

    def _scan(self, f, offset: int, n_chunks: int, be: bool, ctx: ExtractContext):
        headers: dict[int, tuple[tuple[int, int], dict]] = {}
        datas: dict[int, dict[int, tuple[tuple[int, int], int]]] = {}
        stats = {"bad": 0}
        f.seek(offset)
        i = 0
        while i < n_chunks:
            ctx.check()
            batch = f.read(min(n_chunks - i, 2048) * STRIDE)
            if not batch:
                break
            for j in range(len(batch) // STRIDE):
                base = j * STRIDE
                cid, serial, count, obj, status = _tags(batch[base + CHUNK:base + STRIDE], be)
                if status == 0:  # a deleted chunk
                    continue
                if batch[base + CHUNK + 5] != 0xFF:
                    stats["bad"] += 1
                    continue
                if not 0 < obj < MAX_OBJECTS:
                    continue
                key = (serial, i + j)
                if cid == 0:
                    hdr = _header(batch[base:base + CHUNK], be)
                    if hdr is None or count != HDR_TAG_BYTES:
                        continue
                    cur = headers.get(obj)
                    if cur is None or _newer(cur[0], key):
                        headers[obj] = (key, hdr)
                elif count <= CHUNK and cid < (1 << 20):
                    slot = datas.setdefault(obj, {})
                    cur2 = slot.get(cid)
                    if cur2 is None or _newer(cur2[0], key):
                        slot[cid] = (key, count)
                if len(headers) > MAX_OBJECTS:
                    raise LimitExceeded("yaffs1: object limit reached")
            i += len(batch) // STRIDE
        return headers, datas, stats

    def _walk(self, f, offset, headers, datas, ctx: ExtractContext) -> None:
        children: dict[int, list[int]] = {}
        for oid, (_k, hdr) in headers.items():
            if oid != 1:
                children.setdefault(hdr["parent"], []).append(oid)
        stack: list[tuple[int, str, int]] = [(1, "", 0)]
        seen: set[int] = set()
        while stack:
            ctx.check()
            dino, prefix, depth = stack.pop()
            if dino in seen:
                continue
            seen.add(dino)
            if depth > MAX_DEPTH:
                ctx.warn(f"yaffs1: directory depth limit at {prefix}")
                continue
            for oid in sorted(children.get(dino, [])):
                hdr = headers[oid][1]
                name = hdr["name"].decode("utf-8", "surrogateescape")
                if not name or "/" in name or name in (".", ".."):
                    ctx.warn(f"yaffs1: object {oid}: unusable name {name[:40]!r}")
                    continue
                rel = f"{prefix}/{name}" if prefix else name
                meta = {"mtime": hdr["mtime"]} if hdr["mtime"] else {}
                try:
                    kind = hdr["type"]
                    if kind == "dir":
                        ctx.add_dir(rel, mode=hdr["mode"] or None)
                        stack.append((oid, rel, depth + 1))
                    elif kind == "symlink":
                        ctx.add_symlink(rel, hdr["alias"].decode("utf-8", "surrogateescape"), meta=meta)
                    elif kind == "file":
                        self._file(f, offset, ctx, rel, hdr, datas.get(oid, {}), headers, meta)
                    elif kind == "hardlink":
                        tgt = headers.get(hdr["equiv"])
                        if tgt is None or tgt[1]["type"] != "file":
                            ctx.warn(f"yaffs1: hard link {rel} names object {hdr['equiv']}, which is not a file")
                            ctx.add_other(rel, "hardlink")
                        else:
                            self._file(f, offset, ctx, rel, tgt[1], datas.get(hdr["equiv"], {}), headers, meta)
                    else:
                        ctx.add_other(rel, "special", mode=hdr["mode"] or None)
                except LimitExceeded:
                    raise
                except Exception as ex:  # noqa: BLE001 - one bad object must not stop the image
                    ctx.warn(f"yaffs1: {rel}: {type(ex).__name__}: {ex}")

    def _file(self, f, offset, ctx, rel, hdr, chunks, headers, meta) -> None:
        size = hdr["size"]
        if size > ctx.limits.max_file_bytes:
            ctx.warn(f"yaffs1: {rel} exceeds the file size limit")
            return
        if size == 0:
            ctx.add_file(rel, b"", mode=hdr["mode"] or None, meta=meta)
            return
        extent = max(chunks) * CHUNK if chunks else 0
        if size > extent + CLIP_SLACK:
            ctx.warn(f"yaffs1: {rel}: header claims {size} bytes, data chunks reach {extent}; clipped")
            size = extent
        ctx.budget.check("output", size)  # a header's size claim is charged before a byte is written
        tmp = ctx.tempdir() / "file.bin"
        with open(tmp, "wb") as out:
            for cid in sorted(chunks):
                start = (cid - 1) * CHUNK
                if start >= size:
                    break
                (_serial, pos), count = chunks[cid][0], chunks[cid][1]
                f.seek(offset + pos * STRIDE)
                data = f.read(CHUNK)[:count]
                out.seek(start)
                out.write(data[:size - start])
            out.truncate(size)
        ctx.add_file(rel, tmp, mode=hdr["mode"] or None, meta=meta)


HANDLERS = [Yaffs1]
