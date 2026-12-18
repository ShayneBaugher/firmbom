"""Android A/B update payload (``payload.bin``, Chrome OS update_engine format version 2).

Every partition of a full payload is rebuilt from its install operations (REPLACE, REPLACE_BZ, REPLACE_XZ, ZERO,
DISCARD) into ``<name>.img``. What the payload carries to check the result is used:

  * each operation's ``data_sha256_hash`` is compared with the blob it covers,
  * the finished image is compared with ``new_partition_info.hash`` (SHA-256 over the whole partition).

A partition that fails either check is not emitted (a decoder's output counts only when a checksum agrees) and the
failure is named in a warning and in the metadata. A partition that has delta operations (SOURCE_COPY, SOURCE_BSDIFF,
BROTLI_BSDIFF, PUFFDIFF, ZUCCHINI, LZ4DIFF_*, the deprecated MOVE/BSDIFF) is patched onto the build named by
``old_partition_info.hash``, which is not in the payload. When the payload is the scanned input and a file beside it
has that hash (``eng13_payloaddelta.py``), SOURCE_COPY, SOURCE_BSDIFF and BROTLI_BSDIFF (bsdiff patches,
``eng13_bspatch.py``) are applied to it and the result is checked like a full partition. Otherwise (no such file, or an
operation that is not applied: PUFFDIFF, ZUCCHINI, LZ4DIFF_*, MOVE, BSDIFF) the partition is closed and the metadata
lists its name and the hash of the base it needs. The manifest's block size, minor version, partial-update flag, security patch level, maximum timestamp,
dynamic-partition groups, VABC settings, APEX table and signature blob location are recorded.

Layout: ``system/update_engine/update_metadata.proto`` and the payload header description in
``system/update_engine/README.md`` (AOSP, https://android.googlesource.com/platform/system/update_engine/).
Checked on the full OTA payloads of real LineageOS releases (partition hashes agree).
"""

from __future__ import annotations

import bz2
import hashlib
import lzma
import struct
from contextlib import nullcontext
from pathlib import Path
from typing import Any, BinaryIO, Iterator

from ..base import CHUNK, ExtractContext, Handler, LimitExceeded, NotThisFormat, read_at
from . import eng13_payloaddelta
from .eng13_payloaddelta import DELTA_OPS, MAX_PATCH
from .partitions import budget, file_end, safe_name

MAGIC = b"CrAU"
OP_REPLACE, OP_REPLACE_BZ, OP_MOVE, OP_BSDIFF, OP_SOURCE_COPY, OP_SOURCE_BSDIFF = 0, 1, 2, 3, 4, 5
OP_ZERO, OP_DISCARD, OP_REPLACE_XZ, OP_PUFFDIFF, OP_BROTLI_BSDIFF, OP_ZUCCHINI = 6, 7, 8, 9, 10, 11
OP_LZ4DIFF_BSDIFF, OP_LZ4DIFF_PUFFDIFF = 12, 13
FULL_OPS = {OP_REPLACE, OP_REPLACE_BZ, OP_ZERO, OP_DISCARD, OP_REPLACE_XZ}
OP_NAMES = {0: "REPLACE", 1: "REPLACE_BZ", 2: "MOVE", 3: "BSDIFF", 4: "SOURCE_COPY", 5: "SOURCE_BSDIFF",
            6: "ZERO", 7: "DISCARD", 8: "REPLACE_XZ", 9: "PUFFDIFF", 10: "BROTLI_BSDIFF", 11: "ZUCCHINI",
            12: "LZ4DIFF_BSDIFF", 13: "LZ4DIFF_PUFFDIFF"}
MAX_MANIFEST = 64 << 20
MAX_PARTITIONS = 512
MAX_OPS = 1 << 22
HOLE = (1 << 64) - 1  # the sparse-hole start block of an extent


# ------------------------------------------------------------------------ protobuf reader

def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = shift = 0
    while True:
        if pos >= len(buf) or shift > 63:
            raise NotThisFormat("malformed protobuf varint")
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, pos
        shift += 7


def _fields(buf: bytes) -> Iterator[tuple[int, int, Any]]:
    """(field number, wire type, value) of every field; length-delimited values are bytes."""
    pos = 0
    while pos < len(buf):
        key, pos = _varint(buf, pos)
        fno, wt = key >> 3, key & 7
        if wt == 0:
            val, pos = _varint(buf, pos)
        elif wt == 2:
            ln, pos = _varint(buf, pos)
            if pos + ln > len(buf):
                raise NotThisFormat("protobuf length past the end of its message")
            val = buf[pos:pos + ln]
            pos += ln
        elif wt in (1, 5):
            n = 8 if wt == 1 else 4
            if pos + n > len(buf):
                raise NotThisFormat("protobuf field past the end of its message")
            val = buf[pos:pos + n]
            pos += n
        else:
            raise NotThisFormat(f"unsupported protobuf wire type {wt}")
        yield fno, wt, val


def _text(b: bytes) -> str:
    return b.decode("utf-8", "replace")


def _extent(buf: bytes) -> tuple[int, int]:
    start = num = 0
    for fno, wt, v in _fields(buf):
        if wt == 0 and fno == 1:
            start = v
        elif wt == 0 and fno == 2:
            num = v
    return start, num


def _operation(buf: bytes) -> dict[str, Any]:
    op: dict[str, Any] = {"type": 0, "off": 0, "len": 0, "dst": [], "sha": b"", "src": False, "src_ext": [],
                          "src_sha": b"", "dst_len": 0}
    for fno, wt, v in _fields(buf):
        if wt == 0 and fno == 1:
            op["type"] = v
        elif wt == 0 and fno == 2:
            op["off"] = v
        elif wt == 0 and fno == 3:
            op["len"] = v
        elif wt == 2 and fno == 4:
            op["src"] = True
            op["src_ext"].append(_extent(v))
        elif wt == 2 and fno == 6:
            op["dst"].append(_extent(v))
        elif wt == 0 and fno == 7:
            op["dst_len"] = v
        elif wt == 2 and fno == 8:
            op["sha"] = v
        elif wt == 2 and fno == 9:
            op["src_sha"] = v
    return op


def _info(buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for fno, wt, v in _fields(buf):
        if wt == 0 and fno == 1:
            out["size"] = v
        elif wt == 2 and fno == 2:
            out["hash"] = v.hex()
    return out


def _partition(buf: bytes) -> dict[str, Any]:
    p: dict[str, Any] = {"name": "", "ops": [], "new": {}, "old": {}, "version": "", "merge_ops": 0}
    for fno, wt, v in _fields(buf):
        if wt == 2 and fno == 1:
            p["name"] = _text(v)
        elif wt == 2 and fno == 6:
            p["old"] = _info(v)
        elif wt == 2 and fno == 7:
            p["new"] = _info(v)
        elif wt == 2 and fno == 8:
            if len(p["ops"]) >= MAX_OPS:
                raise NotThisFormat("too many operations in one partition")
            p["ops"].append(_operation(v))
        elif wt == 2 and fno == 17:
            p["version"] = _text(v)
        elif wt == 2 and fno == 18:
            p["merge_ops"] += 1
    return p


def _dynamic(buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"groups": []}
    for fno, wt, v in _fields(buf):
        if wt == 2 and fno == 1:
            g: dict[str, Any] = {"name": "", "size": 0, "partitions": []}
            for f2, w2, v2 in _fields(v):
                if w2 == 2 and f2 == 1:
                    g["name"] = _text(v2)
                elif w2 == 0 and f2 == 2:
                    g["size"] = v2
                elif w2 == 2 and f2 == 3:
                    g["partitions"].append(_text(v2))
            out["groups"].append(g)
        elif wt == 0 and fno == 2:
            out["snapshot_enabled"] = bool(v)
        elif wt == 0 and fno == 3:
            out["vabc_enabled"] = bool(v)
        elif wt == 2 and fno == 4:
            out["vabc_compression"] = _text(v)
        elif wt == 0 and fno == 5:
            out["cow_version"] = v
        elif wt == 0 and fno == 7:
            out["compression_factor"] = v
    return out


def parse_manifest(buf: bytes) -> dict[str, Any]:
    m: dict[str, Any] = {"block_size": 4096, "minor_version": 0, "partitions": [], "apex": []}
    for fno, wt, v in _fields(buf):
        if wt == 0 and fno == 3:
            m["block_size"] = v
        elif wt == 0 and fno == 4:
            m["signatures_offset"] = v
        elif wt == 0 and fno == 5:
            m["signatures_size"] = v
        elif wt == 0 and fno == 12:
            m["minor_version"] = v
        elif wt == 2 and fno == 13:
            if len(m["partitions"]) >= MAX_PARTITIONS:
                raise NotThisFormat("too many partitions in the manifest")
            m["partitions"].append(_partition(v))
        elif wt == 0 and fno == 14:
            m["max_timestamp"] = v
        elif wt == 2 and fno == 15:
            m["dynamic"] = _dynamic(v)
        elif wt == 0 and fno == 16:
            m["partial_update"] = bool(v)
        elif wt == 2 and fno == 17:
            a: dict[str, Any] = {}
            for f2, w2, v2 in _fields(v):
                if w2 == 2 and f2 == 1:
                    a["package"] = _text(v2)
                elif w2 == 0 and f2 == 2:
                    a["version"] = v2
                elif w2 == 0 and f2 == 3:
                    a["compressed"] = bool(v2)
            m["apex"].append(a)
        elif wt == 2 and fno == 18:
            m["security_patch_level"] = _text(v)
    if not m["partitions"]:
        raise NotThisFormat("the manifest lists no partitions")
    return m


# -------------------------------------------------------------------------------- building

def _blob_pieces(f: BinaryIO, pos: int, n: int, typ: int, sha: Any) -> Iterator[bytes]:
    """The decoded bytes of one REPLACE* blob; ``sha`` sees every input byte (the operation's hash covers the blob)."""
    f.seek(pos)
    left = n
    dec = None
    if typ == OP_REPLACE_BZ:
        dec = bz2.BZ2Decompressor()
    elif typ == OP_REPLACE_XZ:
        dec = lzma.LZMADecompressor(lzma.FORMAT_XZ)
    while left > 0:
        chunk = f.read(min(CHUNK, left))
        if not chunk:
            raise EOFError("blob past the end of the payload")
        left -= len(chunk)
        sha.update(chunk)
        if dec is None:
            yield chunk
            continue
        if dec.eof:
            continue  # bytes after the end of the stream (padding) are covered by the hash and ignored
        out = dec.decompress(chunk, CHUNK)
        while True:
            if out:
                yield out
            if dec.eof or dec.needs_input:
                break
            out = dec.decompress(b"", CHUNK)
    if dec is not None and not dec.eof:
        raise EOFError("compressed blob ends early")


class _Extents:
    """Writes a stream into destination extents (block runs) of an output file."""

    def __init__(self, out: BinaryIO, extents: list[tuple[int, int]], bs: int):
        self.out = out
        self.runs = [(s * bs, n * bs) for s, n in extents if n > 0]
        self.i = 0
        self.cur = 0

    def write(self, data: bytes) -> None:
        mv = memoryview(data)
        while len(mv):
            if self.i >= len(self.runs):
                return  # more data than the extents hold: the surplus is dropped
            start, ln = self.runs[self.i]
            if self.cur >= ln:
                self.i += 1
                self.cur = 0
                continue
            k = min(len(mv), ln - self.cur)
            self.out.seek(start + self.cur)
            self.out.write(mv[:k])
            mv = mv[k:]
            self.cur += k


def _kinds(part: dict[str, Any]) -> list[str]:
    return sorted({OP_NAMES.get(op["type"], f"type {op['type']}") for op in part["ops"] if op["type"] not in FULL_OPS})


def _applicable(part: dict[str, Any]) -> bool:
    """A delta partition whose every operation is one this reader can apply onto a base."""
    return any(op["type"] in DELTA_OPS for op in part["ops"]) and all(
        op["type"] in FULL_OPS or op["type"] in DELTA_OPS for op in part["ops"])


def _closed_reason(part: dict[str, Any], looked: int | None = None) -> str | None:
    kinds = _kinds(part)
    if not kinds:
        return None
    base = part["old"].get("hash")
    need = f"the base build with partition hash {base}" if base else "the previous build's partition"
    why = f"incremental update ({', '.join(kinds)}): patched onto {need}, which is not in the payload"
    if looked is not None:
        why += (f"; no file beside the input has that hash ({looked} hashed)" if looked
                else "; no file beside the input could be the base")
    elif not _applicable(part):
        why += "; this reader applies SOURCE_COPY, SOURCE_BSDIFF and BROTLI_BSDIFF only"
    return why


def _build(ctx: ExtractContext, f: BinaryIO, base: int, end: int, bs: int, part: dict[str, Any], tmp,
           delta: Path | None = None) -> dict[str, Any]:
    """Rebuild one partition into ``tmp``; returns its metadata. Raises ValueError with the reason on failure.
    ``delta``: the base partition image that SOURCE_* operations are applied to."""
    ops = part["ops"]
    top = max((s + n for op in ops for s, n in op["dst"]), default=0)
    if any(s == HOLE or s + n > (1 << 40) for op in ops for s, n in op["dst"]):
        raise ValueError("an extent lies outside any plausible partition")
    size = max(part["new"].get("size") or 0, top * bs)
    if size == 0:
        raise ValueError("the partition has no destination blocks")
    if size > budget(ctx):
        raise LimitExceeded(f"partition {part['name']!r} of {size} bytes exceeds the output budget")
    checked = bad = src_checked = src_bad = 0
    bsize = eng13_payloaddelta.size_of(part)
    with open(tmp, "w+b") as out, (open(delta, "rb") if delta is not None else nullcontext()) as bf:
        out.truncate(size)
        for op in ops:
            ctx.check()
            t = op["type"]
            if t in (OP_ZERO, OP_DISCARD):
                continue  # the file is zero-filled already
            pos, n = base + op["off"], op["len"]
            if pos + n > end:
                raise ValueError("operation data lies past the end of the payload (payload truncated)")
            sha = hashlib.sha256()
            ext = _Extents(out, op["dst"], bs)
            if t in DELTA_OPS:
                if bf is None or n > MAX_PATCH:
                    raise ValueError("a delta operation has no base image to apply to")

                def blob(pos=pos, n=n, sha=sha) -> bytes:
                    data = read_at(f, pos, n)
                    sha.update(data)
                    return data
                c, b = eng13_payloaddelta.apply(ctx, op, blob, bf, bsize, bs, ext, Path(tmp).parent)
                src_checked += c
                src_bad += b
                if n and len(op["sha"]) == 32:
                    checked += 1
                    bad += sha.digest() != op["sha"]
                continue
            try:
                for piece in _blob_pieces(f, pos, n, t, sha):
                    ext.write(piece)
            except (EOFError, OSError, lzma.LZMAError) as e:
                raise ValueError(f"an operation's data does not decode ({e})") from None
            if len(op["sha"]) == 32:
                checked += 1
                if sha.digest() != op["sha"]:
                    bad += 1
        out.flush()
    if bad:
        raise ValueError(f"{bad} of {checked} operation blobs fail their SHA-256")
    res: dict[str, Any] = {"size": size, "operations": len(ops), "operation_hashes_checked": checked}
    if delta is not None:
        res.update(base_image=delta.name, source_hashes_checked=src_checked, source_hashes_mismatch=src_bad)
    want = part["new"].get("hash")
    if want:
        h = hashlib.sha256()
        with open(tmp, "rb") as g:
            left = part["new"].get("size") or size
            while left > 0:
                ctx.check()
                b = g.read(min(CHUNK, left))
                if not b:
                    break
                h.update(b)
                left -= len(b)
        if h.hexdigest() != want:
            raise ValueError("the rebuilt image does not match new_partition_info.hash")
        res["verified"] = True
    else:
        res["verified"] = False
    return res


class AndroidPayload(Handler):
    name = "android-payload"
    fmt = "android-ota"
    magics = [(0, MAGIC)]
    priority = 70  # above the older android-ota reader, which this one supersedes
    sibling_pattern = staticmethod(lambda name: ".*")  # the files beside the input: a base image for delta operations

    @staticmethod
    def _header(f: BinaryIO, offset: int, end: int) -> tuple[int, int] | None:
        hdr = read_at(f, offset, 24)
        if len(hdr) < 24 or hdr[:4] != MAGIC:
            return None
        version, mlen = struct.unpack_from(">QQ", hdr, 4)
        sig = struct.unpack_from(">I", hdr, 20)[0]
        if version != 2 or not 1 <= mlen <= MAX_MANIFEST or sig > (1 << 20) or offset + 24 + mlen + sig > end:
            return None
        return mlen, sig

    def probe(self, f, offset, size):
        h = self._header(f, offset, file_end(f, offset, None))
        if h is None:
            return None
        try:
            parse_manifest(read_at(f, offset + 24, h[0]))
        except NotThisFormat:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            h = self._header(f, offset, end)
            if h is None:
                raise NotThisFormat("bad update payload header")
            mlen, sig = h
            man = parse_manifest(read_at(f, offset + 24, mlen))
            bs = man["block_size"]
            if bs < 512 or bs > (1 << 20) or bs & (bs - 1):
                raise NotThisFormat(f"bad payload block size {bs}")
            base = offset + 24 + mlen + sig
            work = ctx.tempdir()
            names = [n for n in m.info.get("siblings", ()) if isinstance(n, str)] if offset == 0 else []
            hashed: dict[tuple[str, int], str] = {}  # (file, size) -> SHA-256, shared by the partitions
            done: list[dict[str, Any]] = []
            closed: list[dict[str, str]] = []
            for idx, part in enumerate(man["partitions"], 1):
                ctx.check()
                name = part["name"]
                why = _closed_reason(part)
                label = safe_name(name, f"partition{idx}")
                tmp = work / f"part{idx}.tmp"
                basefile = None
                if why and names and _applicable(part):
                    basefile, looked = eng13_payloaddelta.find_base(ctx, part, Path(src).parent, names, hashed)
                    if basefile is None:
                        why = _closed_reason(part, looked)
                if not why or basefile is not None:
                    why = None
                    try:
                        res = _build(ctx, f, base, end, bs, part, tmp, basefile)
                    except ValueError as e:
                        why = f"not rebuilt: {e}"
                        tmp.unlink(missing_ok=True)
                if why:
                    # named but closed: an entry says so (a handler that adds nothing loses its metadata)
                    closed.append({"name": name, "reason": why})
                    ctx.add_other(f"{label}.closed", "android-ota-closed")
                    ctx.warn(f"payload partition {name!r} not emitted: {why}")
                    continue
                ctx.add_file(f"{label}.img", tmp, meta={"partition": name})
                tmp.unlink(missing_ok=True)
                entry = {"name": name, **res}
                if part["version"]:
                    entry["version"] = part["version"]
                if part["merge_ops"]:
                    entry["cow_merge_operations"] = part["merge_ops"]
                done.append(entry)
            info: dict[str, Any] = {
                "version": 2, "skipped": [c["name"] for c in closed],  # (the keys the older reader wrote)
                "block_size": bs, "minor_version": man["minor_version"], "incremental": man["minor_version"] != 0,
                "partitions": done, "closed": closed, "payload_data_offset": base - offset,
            }
            for key in ("partial_update", "max_timestamp", "security_patch_level", "dynamic", "apex",
                        "signatures_offset", "signatures_size"):
                if man.get(key) not in (None, [], {}):
                    info[key] = man[key]
            ctx.meta["ota"] = info
            ctx.meta["ota_payload_version"] = 2


HANDLERS = [AndroidPayload]
