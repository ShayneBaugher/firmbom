"""Git pack files (``*.pack``) and their v2 index (``*.idx``).

Layout (git's ``Documentation/gitformat-pack.txt``, https://git-scm.com/docs/gitformat-pack, and
``gitformat-pack`` "pack-*.idx" version 2): a pack is ``"PACK"``, a big-endian u32 version (2 or 3), a u32 object
count, that many objects, and a 20-byte SHA-1 of everything before it. An object starts with a variable-length
header (first byte: bit 7 = more, bits 6-4 = type, bits 3-0 = low size bits; then 7 size bits per byte), then a zlib
stream holding the object (types 1 commit, 2 tree, 3 blob, 4 tag) or a delta. An OFS delta (type 6) names its base by
a back offset (git's "+1 per continuation byte" encoding), a REF delta (type 7) by the 20-byte object id; the zlib
data is a delta: source size, target size (varints), then copy (bit 7 set: optional offset and size bytes) and insert
(1-127 literal bytes) instructions.

Output: the newest commit's tree (no other commit names it as a parent; ties go to the later committer time, then
the object id) is written as ``worktree/<path>``; every other blob is ``history/blobs/<id>``; commits and tags are
``history/commits/<id>.txt`` and ``history/tags/<id>.txt``. Trees are not written (their entries name the files).
Checks, recorded in the metadata: the pack's SHA-1 trailer (``pack_checksum``), the size of every inflated
object and every delta result against its declared size, and the delta source size against its base. A thin pack's
REF delta whose base is not in the pack is reported and skipped with its dependants, never guessed.

``*.idx`` (magic ``\\377tOc``, version 2): fan-out table, sorted ids, CRC-32s, offsets, large offsets, the pack's
checksum and the index's own SHA-1 (verified). It lists objects the sibling pack holds, so it opens empty with the
object count in the metadata."""

from __future__ import annotations

import hashlib
import heapq
import struct
import zlib

from ..base import ExtractContext, Handler, NotThisFormat, read_at

TYPE_NAMES = {1: b"commit", 2: b"tree", 3: b"blob", 4: b"tag"}
MAX_CACHE = 512 << 20  # inflated bytes held for delta bases
MAX_TREE_DEPTH = 64
IDX_MAGIC = b"\xfftOc"


def _obj_header(buf: bytes, i: int):
    """(type, size, next index) for the object header at ``buf[i:]``; None when it is cut or absurd."""
    if i >= len(buf):
        return None
    c = buf[i]
    i += 1
    typ, size, shift = (c >> 4) & 7, c & 15, 4
    while c & 0x80:
        if i >= len(buf) or shift > 60:
            return None
        c = buf[i]
        i += 1
        size |= (c & 0x7F) << shift
        shift += 7
    return typ, size, i


def _varint(buf: bytes, i: int):
    n, shift = 0, 0
    while True:
        if i >= len(buf) or shift > 63:
            raise ValueError("cut size")
        c = buf[i]
        i += 1
        n |= (c & 0x7F) << shift
        shift += 7
        if not c & 0x80:
            return n, i


def apply_delta(base: bytes, delta: bytes, limit: int = 1 << 40) -> bytes:
    """Apply a git delta; ValueError when it is malformed, does not fit its base or would exceed ``limit`` bytes."""
    src, i = _varint(delta, 0)
    dst, i = _varint(delta, i)
    if dst > limit:
        raise ValueError(f"delta result of {dst} bytes is over the limit")
    if src != len(base):
        raise ValueError("delta source size differs from its base")
    out = bytearray()
    n = len(delta)
    while i < n:
        op = delta[i]
        i += 1
        if op & 0x80:
            off = size = 0
            for k in range(4):
                if op & (1 << k):
                    if i >= n:
                        raise ValueError("cut copy")
                    off |= delta[i] << (8 * k)
                    i += 1
            for k in range(3):
                if op & (0x10 << k):
                    if i >= n:
                        raise ValueError("cut copy")
                    size |= delta[i] << (8 * k)
                    i += 1
            size = size or 0x10000
            if off + size > len(base):
                raise ValueError("copy outside the base")
            out += base[off:off + size]
        elif op:
            if i + op > n:
                raise ValueError("cut insert")
            out += delta[i:i + op]
            i += op
        else:
            raise ValueError("delta opcode 0")
        if len(out) > dst:
            raise ValueError("delta result longer than declared")
    if len(out) != dst:
        raise ValueError("delta result shorter than declared")
    return bytes(out)


def _inflate(f, pos: int, size: int, limit: int):
    """(data, compressed length) of the zlib stream at ``pos`` that must inflate to exactly ``size`` bytes."""
    d = zlib.decompressobj()
    out = bytearray()
    used = 0
    chunk = 4096
    while True:
        buf = read_at(f, pos + used, chunk)
        if not buf:
            raise ValueError("object is cut")
        try:
            out += d.decompress(buf, size + 1 - len(out))
        except zlib.error as ex:
            raise ValueError(f"zlib: {ex}") from ex
        if len(out) > size:
            raise ValueError("object longer than declared")
        if d.eof:
            used += len(buf) - len(d.unused_data)
            break
        if d.unconsumed_tail:  # output capped, cannot happen before size + 1
            raise ValueError("object longer than declared")
        used += len(buf)
        chunk = min(chunk * 4, 1 << 20)
    if len(out) != size:
        raise ValueError("object shorter than declared")
    return bytes(out), used


def _parse_commit(data: bytes):
    tree, parents, when = None, [], 0
    for line in data.split(b"\n"):
        if not line:
            break
        if line.startswith(b"tree "):
            tree = line[5:].decode("ascii", "replace")
        elif line.startswith(b"parent "):
            parents.append(line[7:].decode("ascii", "replace"))
        elif line.startswith(b"committer "):
            bits = line.rsplit(b" ", 2)
            try:
                when = int(bits[-2])
            except (ValueError, IndexError):
                when = 0
    return tree, parents, when


def _parse_tree(data: bytes):
    out, i, n = [], 0, len(data)
    while i < n:
        sp = data.find(b" ", i)
        nul = data.find(b"\0", sp + 1) if sp >= 0 else -1
        if sp < 0 or nul < 0 or nul + 21 > n:
            return None
        out.append((data[i:sp], data[sp + 1:nul], data[nul + 1:nul + 21].hex()))
        i = nul + 21
    return out


class GitPack(Handler):
    name = "git-pack"
    fmt = "git-pack"
    magics = [(0, b"PACK\x00\x00\x00\x02"), (0, b"PACK\x00\x00\x00\x03")]
    carvable = False  # whole file only: the trailer is the only end marker and eight bytes are a weak signature
    priority = 40

    def probe(self, f, offset, size):
        head = read_at(f, offset, 64)
        total = size - offset
        if len(head) < 12 or total < 32:
            return None
        count = struct.unpack_from(">I", head, 8)[0]
        if count == 0 or count * 9 > total - 32:
            return None  # an object is at least a header byte and an 8-byte zlib stream
        hdr = _obj_header(head, 12)
        if hdr is None or hdr[0] not in (1, 2, 3, 4, 6, 7):
            return None
        return self.match(offset, None, objects=count)

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            head = read_at(f, offset, 12)
            if head[:4] != b"PACK" or len(head) < 12:
                raise NotThisFormat("git pack header")
            count = struct.unpack_from(">I", head, 8)[0]
            objs, order, pending, pos, failed = {}, [], [], 12, 0
            by_pos: dict[int, tuple[int, bytes]] = {}
            cached = 0
            for n in range(count):
                ctx.check()
                hdr = _obj_header(read_at(f, offset + pos, 32), 0)
                if hdr is None:
                    raise NotThisFormat("git pack object header")
                typ, size, hl = hdr
                p = offset + pos
                base_ref = None
                if typ == 6:
                    raw = read_at(f, p + hl, 16)
                    j = 0
                    c = raw[0] if raw else 0
                    back = c & 0x7F
                    while c & 0x80:
                        j += 1
                        if j >= len(raw):
                            raise NotThisFormat("git pack ofs-delta offset")
                        c = raw[j]
                        back = ((back + 1) << 7) | (c & 0x7F)
                    base_ref = ("ofs", pos - back)
                    hl += j + 1
                elif typ == 7:
                    base_ref = ("ref", read_at(f, p + hl, 20).hex())
                    hl += 20
                elif typ not in TYPE_NAMES:
                    raise NotThisFormat("git pack object type")
                if size > ctx.budget.file_room()[0] or size > 1032 * max(end - p, 1):
                    ctx.warn(f"git-pack: object at {pos} declares {size} bytes, over the limit; skipped")
                    raise NotThisFormat("git pack object too large to read")
                try:
                    data, used = _inflate(f, p + hl, size, size)
                except ValueError as ex:
                    if n == 0:
                        raise NotThisFormat(f"git pack first object: {ex}") from ex
                    ctx.warn(f"git-pack: object {n} at {pos}: {ex}; the objects after it are not read")
                    break
                rec = (typ, base_ref, data, pos)
                if base_ref is None:
                    self._finish(objs, order, by_pos, typ, data, pos)
                    cached += len(data)
                else:
                    pending.append(rec)
                    cached += len(data)
                if cached > MAX_CACHE:
                    ctx.warn("git-pack: more than 512 MiB of objects held for deltas; the rest is not read")
                    break
                pos += hl + used
            failed = self._resolve(pending, objs, order, by_pos, ctx, [cached])
            tail = read_at(f, offset + pos, 20)
            ok = len(tail) == 20 and offset + pos + 20 <= end
            checksum = "absent"
            if ok:
                h = hashlib.sha1()
                f.seek(offset)
                left = pos
                while left:
                    ctx.check()
                    b = f.read(min(left, 1 << 20))
                    if not b:
                        break
                    h.update(b)
                    left -= len(b)
                checksum = "verified" if h.digest() == tail else "mismatch"
                ctx.consumed = pos + 20
            if checksum == "mismatch":
                ctx.warn("git-pack: the SHA-1 trailer does not match the pack")
            ctx.meta.update(objects=len(order), objects_declared=count, pack_checksum=checksum,
                            unresolved_deltas=failed)
            self._emit(objs, order, ctx)

    @staticmethod
    def _finish(objs, order, by_pos, typ, data, pos):
        oid = hashlib.sha1(TYPE_NAMES[typ] + b" %d\0" % len(data) + data).hexdigest()
        if oid not in objs:
            objs[oid] = (typ, data)
            order.append(oid)
        by_pos[pos] = (typ, data)
        return oid

    def _resolve(self, pending, objs, order, by_pos, ctx, held):
        """Resolve deltas until no more progress; the number left unresolved."""
        # The order is that of repeated passes over the pending list (a delta whose base appears earlier in the same
        # pass is resolved in that pass), but each record is looked at only when its base appears: a chain stored
        # last link first costs one step per link, not one pass over everything per link.
        waiting: dict[tuple[str, object], list[int]] = {}
        ready: list[int] = []
        for i, (_t, (kind, ref), _d, _p) in enumerate(pending):
            have = by_pos.get(ref) if kind == "ofs" else objs.get(ref)
            if have is None:
                waiting.setdefault((kind, ref), []).append(i)
            else:
                ready.append(i)
        resolved: set[int] = set()
        while ready:
            heapq.heapify(ready)
            later: list[int] = []
            while ready:
                ctx.check()
                i = heapq.heappop(ready)
                _typ, (kind, ref), delta, pos = pending[i]
                base = by_pos.get(ref) if kind == "ofs" else objs.get(ref)
                resolved.add(i)
                try:
                    data = apply_delta(base[1], delta, min(ctx.budget.file_room()[0], MAX_CACHE - held[0]))
                except ValueError as ex:
                    ctx.warn(f"git-pack: delta at {pos}: {ex}")
                    continue
                held[0] += len(data)
                oid = self._finish(objs, order, by_pos, base[0], data, pos)
                for key in (("ofs", pos), ("ref", oid)):
                    for j in waiting.pop(key, ()):
                        heapq.heappush(ready, j) if j > i else later.append(j)
            ready = later
        pending[:] = [rec for i, rec in enumerate(pending) if i not in resolved]
        for _typ, (kind, ref), _d, pos in pending:
            ctx.warn(f"git-pack: delta at {pos} needs a base ({'offset ' if kind == 'ofs' else 'object '}{ref}) "
                     "not in the pack (a thin pack); skipped")
        return len(pending)

    def _emit(self, objs, order, ctx):
        commits = {}
        for oid in order:
            typ, data = objs[oid]
            if typ == 1:
                commits[oid] = _parse_commit(data)
        referenced = {p for (_t, parents, _w) in commits.values() for p in parents}
        tips = sorted((c for c in commits if c not in referenced), key=lambda c: (commits[c][2], c))
        placed: dict[str, str] = {}
        if tips:
            tip = tips[-1]
            ctx.meta["tip_commit"] = tip
            self._walk(commits[tip][0], "worktree", objs, ctx, placed, 0)
        for oid in order:
            typ, data = objs[oid]
            if typ == 3 and oid not in placed:
                ctx.add_file(f"history/blobs/{oid}", data)
            elif typ == 1:
                ctx.add_file(f"history/commits/{oid}.txt", data)
            elif typ == 4:
                ctx.add_file(f"history/tags/{oid}.txt", data)
        ctx.meta["commits"] = len(commits)

    def _walk(self, tree_id, prefix, objs, ctx, placed, depth):
        ctx.check()
        obj = objs.get(tree_id)
        if obj is None or obj[0] != 2 or depth > MAX_TREE_DEPTH:
            if obj is None:
                ctx.warn(f"git-pack: tree {tree_id} is not in the pack")
            return
        entries = _parse_tree(obj[1])
        if entries is None:
            ctx.warn(f"git-pack: tree {tree_id} is malformed")
            return
        for mode, name, oid in entries:
            path = prefix + "/" + name.decode("utf-8", "surrogateescape")
            if mode == b"40000":
                ctx.add_dir(path)
                self._walk(oid, path, objs, ctx, placed, depth + 1)
            elif mode == b"160000":
                ctx.add_other(path, "git submodule " + oid)
            else:
                blob = objs.get(oid)
                if blob is None or blob[0] != 3:
                    ctx.warn(f"git-pack: {path}: blob {oid} is not in the pack")
                elif mode == b"120000":
                    ctx.add_symlink(path, blob[1])
                    placed[oid] = path
                else:
                    ctx.add_file(path, blob[1], mode=0o755 if mode == b"100755" else 0o644)
                    placed[oid] = path


class GitPackIndex(Handler):
    name = "git-pack-index"
    fmt = "git-pack-index"
    magics = [(0, IDX_MAGIC + b"\x00\x00\x00\x02")]
    carvable = False
    priority = 40

    @staticmethod
    def _layout(f, offset, size):
        head = read_at(f, offset, 8 + 1024)
        if len(head) < 8 + 1024 or head[:8] != IDX_MAGIC + b"\x00\x00\x00\x02":
            return None
        fan = struct.unpack_from(">256I", head, 8)
        if any(b < a for a, b in zip(fan, fan[1:])):
            return None
        n = fan[255]
        base = 8 + 1024 + n * 28 + 40
        if base > size - offset:
            return None
        return n, base

    def probe(self, f, offset, size):
        lay = self._layout(f, offset, size)
        if lay is None:
            return None
        n, base = lay
        # the 4-byte offsets decide how many 8-byte large offsets follow; read them to size the file exactly
        off_pos = offset + 8 + 1024 + n * 24
        large = 0
        pos = 0
        while pos < n:
            part = read_at(f, off_pos + pos * 4, min(n - pos, 1 << 16) * 4)
            if len(part) % 4 or not part:
                return None
            large += sum(1 for k in range(0, len(part), 4) if part[k] & 0x80)
            pos += len(part) // 4
        total = base + large * 8
        if total > size - offset:
            return None
        return self.match(offset, total, objects=n)

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            total = m.length if m.length is not None else (length or 0)
            lay = self._layout(f, offset, offset + total)
            if lay is None or total < 40:
                raise NotThisFormat("git pack index")
            h = hashlib.sha1()
            f.seek(offset)
            left = total - 20
            while left:
                ctx.check()
                b = f.read(min(left, 1 << 20))
                if not b:
                    raise NotThisFormat("git pack index is cut")
                h.update(b)
                left -= len(b)
            ok = h.digest() == f.read(20)
            pack_sum = read_at(f, offset + total - 40, 20).hex()
        ctx.meta.update(objects=lay[0], pack_sha1=pack_sum, index_checksum="verified" if ok else "mismatch",
                        opened_empty=ok)
        if not ok:
            ctx.warn("git-pack-index: the SHA-1 trailer does not match the index")
        ctx.consumed = total


HANDLERS = [GitPack, GitPackIndex]
