"""ZPAQ archives (``.zpaq``): journaling archives (zpaq 7.x) and streaming archives (older tools, libzpaq users).

Specification: Matt Mahoney, "The ZPAQ Open Standard Format for Highly Compressed Data" and the journaling archive
format notes, http://mattmahoney.net/dc/zpaq.html; the public-domain reference ``zpaq`` 7.15 (``zpaq.cpp``,
``libzpaq.cpp``, https://github.com/zpaq/zpaq) was read for the block layout. The block decoder is ``codecs/zpaq.py``.

Layout. An archive is a run of blocks: the 13-byte locator tag, ``zPQ``, level (1 or 2), type 1, a header, then segments
``01 name 00 comment 00 00 <data> 00 00 00 00 (fe | fd + SHA-1)``, ended by ``ff``.

* Journaling archives name each segment ``jDC<date 14 digits><c|d|h|i><number 10 digits>`` with a comment ending
  ``jDC\\x01``. ``c`` starts a transaction (8-byte size of the data blocks that follow), ``d`` holds the fragments of one
  data block (concatenated, then a size table), ``h`` lists a data block's fragments (compressed size, then SHA-1 and size
  per fragment), ``i`` is the index: ``date[8] name 00 nattr[4] attr[nattr] nptr[4] ptr[nptr][4]`` per file, or
  ``0[8] name 00`` for a deletion. A file is the fragments its pointers name, in order. The latest transaction wins, so
  the extracted tree is what ``zpaq x`` writes (older versions are not extracted).
* Streaming archives (no ``jDC`` names): each named segment is a file; a segment without a name continues the previous one.

Every fragment is checked against its SHA-1 from the ``h`` block and every segment against its SHA-1 trailer when it has
one; a file with a bad or missing fragment is not emitted (it is recorded and warned about). Pure Python decoding is slow
(modelled blocks run at a few KB/s, unmodelled LZ77 blocks at about 100 KB/s), so a data block over ``MAX_BLOCK_BYTES`` is
named and left closed. Encrypted archives (random salt first) are not recognised.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, zpaq

MAX_READ = 512 << 20
MAX_BLOCK_BYTES = 8 << 20  # decoded bytes of one data block (pure Python speed)
CACHE_BYTES = 64 << 20
MAX_MODEL_BYTES = 256e6
MAX_STEPS = 60_000_000
MAX_FILES = 200_000
JDC = b"jDC\x01"
SIG = zpaq.TAG + b"zPQ"


def _header_at(data: bytes, pos: int):
    """(level, header, position after the header) of the block whose tag starts at ``pos``, or None."""
    if data[pos:pos + 16] != SIG:
        return None
    p = pos + 16
    if p + 2 > len(data) or data[p] not in (1, 2) or data[p + 1] != 1:
        return None
    try:
        hdr, end = zpaq.read_header(data, p + 2)
    except zpaq.ZpaqError:
        return None
    if data[p] == 1 and not hdr.comps:
        return None
    return data[p], hdr, end


class Seg:
    __slots__ = ("name", "comment", "start", "end", "sha1", "out", "error", "block")

    def __init__(self, name: bytes, comment: bytes, start: int, block: "Blk") -> None:
        self.name, self.comment, self.start, self.block = name, comment, start, block
        self.end = 0
        self.sha1: bytes | None = None
        self.out: bytes | None = None  # decoded now (everything but journaling data blocks)
        self.error: str | None = None


class Blk:
    def __init__(self, pos: int, level: int, header) -> None:
        self.pos, self.level, self.header = pos, level, header
        self.segs: list[Seg] = []


def _decoder(blk: Blk, ctx: ExtractContext) -> zpaq.Block:
    return zpaq.Block(blk.header, max_memory=MAX_MODEL_BYTES, max_steps=MAX_STEPS, check=ctx.check)


def _allowance(seg: "Seg", data: bytes, room: int) -> tuple[int, int]:
    """(output limit, ZPAQL instruction limit) for a segment decoded while walking. A journaling segment states its
    size in the comment; a streamed one does not, so the instruction limit follows its compressed bound."""
    c = seg.comment
    k = 0
    while k < len(c) and 48 <= c[k] <= 57:
        k += 1
    if k and c.endswith(JDC) and c[k:k + 1] == b" ":
        usize = int(c[:k])
        return min(room, usize), min(MAX_STEPS, 1_000_000 + 2000 * usize)
    return room, min(MAX_STEPS, 1_000_000 + 400 * (len(data) - seg.start))


def _walk(data: bytes, ctx: ExtractContext) -> tuple[list[Blk], int, list[str]]:
    """Walk the blocks. Journaling data segments are skipped, every other segment is decoded in place (its end is only
    known by decoding it). Returns (blocks, end of the last whole block, notes)."""
    blocks: list[Blk] = []
    notes: list[str] = []
    pos = 0
    whole = 0
    room = ctx.budget.file_room()[0]
    spent = 0
    while True:
        ctx.check()
        i = data.find(SIG, pos)
        if i < 0:
            break
        h = _header_at(data, i)
        if h is None:
            notes.append(f"block header at {i} is not valid")
            pos = i + 1
            continue
        if i != whole:
            notes.append(f"{i - whole} bytes before the block at {i} belong to no block")
        level, hdr, p = h
        blk = Blk(i, level, hdr)
        modeled = bool(hdr.comps)
        dec = None
        bad = None
        while p < len(data) and data[p] == 1:
            try:
                e = data.index(b"\x00", p + 1)
                name = data[p + 1:e]
                e2 = data.index(b"\x00", e + 1)
                comment = data[e + 1:e2]
            except ValueError:
                bad = "truncated segment header"
                break
            if e2 + 1 >= len(data) or data[e2 + 1] != 0:
                bad = "missing reserved byte"
                break
            seg = Seg(name, comment, e2 + 2, blk)
            blk.segs.append(seg)
            journal_data = (len(name) == 28 and name.startswith(b"jDC") and comment.endswith(JDC)
                            and name[17:18] == b"d")
            try:
                if journal_data:
                    seg.end = zpaq.skip_segment(data, seg.start, modeled)
                else:
                    if dec is None:
                        dec = _decoder(blk, ctx)
                    out, seg.end = dec.decode_segment(data, seg.start, *_allowance(seg, data, max(0, room - spent)))
                    seg.out = out
                    spent += len(out)
            except CodecError as ex:
                seg.error = str(ex)
                bad = f"segment {name[:40]!r}: {ex}"
                break
            m = seg.end
            if data[m] == 253:
                seg.sha1 = bytes(data[m + 1:m + 21])
                if len(seg.sha1) < 20:
                    bad = "truncated SHA-1"
                    break
                p = m + 21
            elif data[m] == 254:
                p = m + 1
            else:
                bad = "missing end-of-segment marker"
                break
            if seg.out is not None and seg.sha1 is not None and hashlib.sha1(seg.out).digest() != seg.sha1:
                seg.error = "SHA-1 mismatch"
                seg.out = None
                notes.append(f"segment {name[:40]!r}: SHA-1 mismatch")
        if bad is None and p < len(data) and data[p] == 255:
            whole = pos = p + 1
        else:
            notes.append(f"block at {i}: {bad or 'no end-of-block marker'}")
            pos = i + 1
        blocks.append(blk)
    return blocks, whole, notes


def _num(b: bytes) -> int:
    return int(b) if b.isdigit() else -1


class Index:
    """What the journaling blocks say: fragment table, data blocks and the latest state of every file."""

    def __init__(self) -> None:
        self.frags: dict[int, tuple[bytes, int]] = {}  # fragment id -> (sha1, size)
        self.hblock: dict[int, list[int]] = {}  # first fragment id of a data block -> its fragment ids
        self.dseg: dict[int, Seg] = {}  # first fragment id -> the data segment
        self.files: dict[str, tuple[int, int, list[int]]] = {}  # name -> (date, attr, fragment ids)
        self.versions = 0
        self.notes: list[str] = []


def _index(blocks: list[Blk]) -> Index:
    ix = Index()
    stop = False
    for blk in blocks:
        for seg in blk.segs:
            name = seg.name
            if stop or not (len(name) == 28 and name.startswith(b"jDC") and seg.comment.endswith(JDC)):
                continue
            kind, num = name[17:18], _num(name[18:28])
            if kind == b"d":
                ix.dseg[num] = seg
                continue
            out = seg.out
            if out is None:
                ix.notes.append(f"index segment {name.decode('latin-1')} is unreadable: {seg.error}")
                continue
            if kind == b"c":
                if len(out) < 8:
                    ix.notes.append("transaction header is too short")
                    continue
                if struct.unpack_from("<q", out)[0] < 0:
                    ix.notes.append("incomplete transaction: later blocks ignored")
                    stop = True
                    continue
                ix.versions += 1
            elif kind == b"h":
                if len(out) % 24 != 4 or num < 1:
                    ix.notes.append(f"fragment table {name.decode('latin-1')} is malformed")
                    continue
                n = (len(out) - 4) // 24
                ids = []
                for k in range(n):
                    o = 4 + 24 * k
                    ix.frags[num + k] = (bytes(out[o:o + 20]), struct.unpack_from("<I", out, o + 20)[0])
                    ids.append(num + k)
                ix.hblock[num] = ids
            elif kind == b"i":
                _parse_index(out, ix)
    return ix


def _parse_index(out: bytes, ix: Index) -> None:
    p, end = 0, len(out)
    while p + 9 <= end:
        date = struct.unpack_from("<q", out, p)[0]
        p += 8
        z = out.find(b"\x00", p)
        if z < 0:
            ix.notes.append("index entry without a name terminator")
            return
        name = out[p:z].decode("utf-8", "surrogateescape")
        p = z + 1
        if date == 0:
            ix.files.pop(name, None)
            continue
        if p + 4 > end:
            ix.notes.append("index entry without attributes")
            return
        na = struct.unpack_from("<I", out, p)[0]
        p += 4
        if na > 65535 or p + na + 4 > end:
            ix.notes.append("index entry has a bad attribute length")
            return
        attr = int.from_bytes(out[p:p + min(na, 8)], "little")
        p += na
        ni = struct.unpack_from("<I", out, p)[0]
        p += 4
        if ni > (end - p) // 4:
            ix.notes.append("index entry has a bad pointer count")
            return
        ptr = list(struct.unpack_from(f"<{ni}I", out, p)) if ni else []
        p += 4 * ni
        if len(ix.files) >= MAX_FILES:
            ix.notes.append("too many files in the index")
            return
        ix.files[name] = (date, attr, ptr)


class _Blocks:
    """Decoded data blocks, checked against the fragment table, with a small cache."""

    def __init__(self, data: bytes, ix: Index, ctx: ExtractContext) -> None:
        self.data, self.ix, self.ctx = data, ix, ctx
        self.cache: dict[int, dict[int, bytes] | str] = {}
        self.cached = 0
        self.owner: dict[int, int] = {}
        for first, ids in ix.hblock.items():
            for i in ids:
                self.owner[i] = first

    def fragment(self, fid: int) -> bytes:
        """The bytes of fragment ``fid`` or raise ``ValueError`` saying why they cannot be had."""
        first = self.owner.get(fid)
        if first is None:
            raise ValueError(f"fragment {fid} is not listed in any fragment table")
        got = self.cache.get(first)
        if got is None:
            got = self._decode(first)
            if len(self.cache) >= 1 and self.cached > CACHE_BYTES:
                self.cache.clear()
                self.cached = 0
            self.cache[first] = got
            if isinstance(got, dict):
                self.cached += sum(len(v) for v in got.values())
        if isinstance(got, str):
            raise ValueError(got)
        if fid not in got:
            raise ValueError(f"fragment {fid} failed its SHA-1 check")
        return got[fid]

    def _decode(self, first: int) -> dict[int, bytes] | str:
        ix = self.ix
        seg = ix.dseg.get(first)
        if seg is None:
            return f"data block {first} is missing"
        ids = ix.hblock[first]
        need = sum(ix.frags[i][1] for i in ids)
        if need > MAX_BLOCK_BYTES:
            return f"data block {first} holds {need} bytes: too slow to decode here, left closed"
        try:
            dec = _decoder(seg.block, self.ctx)
            out, _ = dec.decode_segment(self.data, seg.start, need + 4 * len(ids) + 64,
                                        min(4 * MAX_STEPS, 2_000_000 + 1500 * need))
        except CodecError as ex:
            return f"data block {first}: {ex}"
        if len(out) < need:
            return f"data block {first} decodes to {len(out)} of {need} bytes"
        res: dict[int, bytes] = {}
        o = 0
        for i in ids:
            sha, size = ix.frags[i]
            piece = out[o:o + size]
            o += size
            if hashlib.sha1(piece).digest() == sha:
                res[i] = piece
        return res


def _journal(data: bytes, blocks: list[Blk], ctx: ExtractContext) -> int:
    ix = _index(blocks)
    for n in ix.notes:
        ctx.warn(f"zpaq: {n}")
    ctx.meta["zpaq_versions"] = ix.versions
    store = _Blocks(data, ix, ctx)
    made = 0
    for name, (date, attr, ptr) in ix.files.items():
        ctx.check()
        mode = (attr >> 8) & 0o7777 if attr & 255 == ord("u") else None
        if name.endswith("/"):
            ctx.add_dir(name, mode)
            continue
        size = 0
        miss = None
        for fid in ptr:
            if fid not in ix.frags:
                miss = f"fragment {fid} is not listed in any fragment table"
                break
            size += ix.frags[fid][1]
        if miss is None and size > ctx.budget.file_room()[0]:
            raise ctx.budget.overrun(*ctx.budget.file_room()[1:])
        pieces = []
        if miss is None:
            try:
                for fid in ptr:
                    pieces.append(store.fragment(fid))
            except ValueError as ex:
                miss = str(ex)
        if miss is not None:
            ctx.add_other(name, "zpaq-unread")
            ctx.warn(f"{name}: not extracted: {miss}")
            continue
        ctx.add_file(name, b"".join(pieces), mode=mode)
        made += 1
    return made


def _streaming(blocks: list[Blk], ctx: ExtractContext) -> int:
    files: list[tuple[str, list[bytes], bool]] = []
    name = "data"
    for blk in blocks:
        for seg in blk.segs:
            if seg.name:
                name = seg.name.decode("utf-8", "surrogateescape").replace("\\", "/")
                files.append((name, [], True))
            elif not files:
                files.append((name, [], True))
            if seg.out is None:
                files[-1] = (files[-1][0], files[-1][1], False)
                ctx.warn(f"{files[-1][0]}: segment not decoded: {seg.error}")
            else:
                files[-1][1].append(seg.out)
    made = 0
    for fname, parts, ok in files:
        ctx.check()
        if not ok:
            ctx.add_other(fname, "zpaq-unread")
            continue
        ctx.add_file(fname, b"".join(parts))
        made += 1
    return made


class Zpaq(Handler):
    name = "zpaq"
    fmt = "zpaq"
    magics = [(0, SIG)]
    carvable = False
    priority = 50
    # three tiny archives (libzpaq streaming, zpaq 7.15 journaling at -m2 and -m4) for `bench fuzz` (decoding is slow)
    fuzz_seeds = tuple(bytes.fromhex(h) for h in (
        "376b5374a03183d38cb228b0d37a505101014d00020400000901a00208ff0306080802040a0a050001800604010314ff0704"
        "020414ff09080720ff005f01705f023b705f0387113b705f04484721705f05419703705f07468701705f084470380001612e"
        "74787400636d740000ff8b26b54a434e71f499c5d2de70d37f18a34886a0ec4da8cf15cf0d1ae9bbeedd0b6700000000fd1f"
        "21023e5fefa8127a01c5d320f7184621e080e2ff",
        "376b5374a03183d38cb228b0d37a50510201070000000000000000016a444332303236313231373034323432366330303030"
        "3030303030310038206a44430100000000000900b80100000000000000000000fd8a1e354806de5f109a25a59a4b2c51b23b"
        "1ed712ff376b5374a03183d38cb228b0d37a505102010e00091000140000126887ff58723800016a44433230323631323137"
        "3034323432366430303030303030303031003630206a444301000000000151012e01efff2f0d040c141c3701370237033704"
        "38cb8250470883580701df002f334701370242af03ef002f1e02cf03370342d702500f03af0781370342d70350438f055847"
        "0137013f0a42d702501a1a470337010701df012f3d43ef022f3842af01df012f1542d701500f0242af018181370242d70150"
        "1a1a3f1a42d701500702cf024842af0381370242d702501a1a1a470237013fbd0701df022f390703eb27344237064337070f"
        "034701c95802aa83580f04418b501f0243ef002f081a45601109393ff341370407060f03d150070789580437010701df032f"
        "2b43ef012f2642af01df012f1442d701500f02af018181370242d701501a1a3f0942d701501a470437013fcf0701df042f22"
        "43ef072f1d0f044260390941370442d70850438f08580702023702df002f030437013800540b1b6b2b03117b7ba303617b3b"
        "d301795b2b0c85784002031048090000000000000000fd46f51683701f3c97b9c75dfd227d755a6aa81509ff376b5374a031"
        "83d38cb228b0d37a50510201070000000000000000016a444332303236313231373034323432366830303030303030303031"
        "003238206a44430100000000001d00b80100001f21023e5fefa8127a01c5d320f7184621e080e23000000000000000fd57c6"
        "2a54f5cc209a65cc7ba675b1efb6ca02ea9eff376b5374a03183d38cb228b0d37a505102010e00091000140000126887ff58"
        "723800016a444332303236313231373034323432366930303030303030303031003535206a444301000000000163012e01ef"
        "ff2f0d040c141c370137023703370438cb8250470883580701df002f334701370242af03ef002f1e02cf03370342d702500f"
        "03af0781370342d70350438f0558470137013f0a42d702501a1a470337010701df012f3d43ef022f3842af01df012f1542d7"
        "01500f0242af018181370242d701501a1a3f1a42d701500702cf024842af0381370242d702501a1a1a470237013fbd0701df"
        "022f390703eb27344237064337070f034701c95802aa83580f04418b501f0243ef002f081a45601109393ff341370407060f"
        "03d150070789580437010701df032f2b43ef012f2642af01df012f1442d701500f02af018181370242d701501a1a3f0942d7"
        "01501a470437013fcf0701df042f2243ef072f1d0f044260390941370442d70850438f08580702023702df002f0304370138"
        "007cb9ff27756b93000048737b0118000000a86b0f02000000b8ff27756b8b3c5a980b1d1e5d24d3210d0c00000008000000"
        "0000000000fd7e57281453bd5c4ded5e0ff4ab52f7170b10e0e1ff",
        "376b5374a03183d38cb228b0d37a50510201070000000000000000016a444332303236313231373034323432366330303030"
        "3030303030310038206a44430100000000000900c10000000000000000000000fdd0ac78a05fd793a0d220d442026ec0e9ae"
        "5fc226ff376b5374a03183d38cb228b0d37a505101014c0009100000080305080b00080e01080e02080e03080e0404121407"
        "08000718ff00126887ff58725f00345f004a46193b0970193b0970193b0970193b0970193b093b705f064697188501703800"
        "016a444332303236313231373034323432366430303030303030303031003630206a4443010000ff1b7e40267110576163ec"
        "a4642a38da73a4608426fd6f16134d92919a935c3200000000fd46f51683701f3c97b9c75dfd227d755a6aa81509ff376b53"
        "74a03183d38cb228b0d37a50510201070000000000000000016a444332303236313231373034323432366830303030303030"
        "303031003238206a44430100000000001d00c10000001f21023e5fefa8127a01c5d320f7184621e080e23000000000000000"
        "fdd936c2d1058b48132cc65cd6f60e4ed2c98229a5ff376b5374a03183d38cb228b0d37a505102010e000910001400001268"
        "87ff58723800016a444332303236313231373034323432366930303030303030303031003535206a44430100000000016301"
        "2e01efff2f0d040c141c370137023703370438cb8250470883580701df002f334701370242af03ef002f1e02cf03370342d7"
        "02500f03af0781370342d70350438f0558470137013f0a42d702501a1a470337010701df012f3d43ef022f3842af01df012f"
        "1542d701500f0242af018181370242d701501a1a3f1a42d701500702cf024842af0381370242d702501a1a1a470237013fbd"
        "0701df022f390703eb27344237064337070f034701c95802aa83580f04418b501f0243ef002f081a45601109393ff3413704"
        "07060f03d150070789580437010701df032f2b43ef012f2642af01df012f1442d701500f02af018181370242d701501a1a3f"
        "0942d701501a470437013fcf0701df042f2243ef072f1d0f044260390941370442d70850438f08580702023702df002f0304"
        "370138007cb9ff27756b93000048737b0118000000a86b0f02000000b8ff27756b8b3c5a980b1d1e5d24d3210d0c00000008"
        "0000000000000000fd7e57281453bd5c4ded5e0ff4ab52f7170b10e0e1ff",
    ))

    def probe(self, f, offset, size):
        head = read_at(f, offset, 70000)
        h = _header_at(head, 0)
        if h is None:
            return None
        return self.match(offset, None, level=h[0], components=len(h[1].comps))

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            if end - offset > MAX_READ:
                ctx.add_other("zpaq-archive", "zpaq")
                ctx.warn(f"ZPAQ archive of {end - offset} bytes is over the {MAX_READ} byte read limit: named only")
                return
            data = read_at(f, offset, end - offset)
        blocks, whole, notes = _walk(data, ctx)
        for n in notes[:20]:
            ctx.warn(f"zpaq: {n}")
        if not blocks:
            raise NotThisFormat("no ZPAQ block could be read")
        ctx.meta["zpaq_level"] = m.info.get("level")
        journal = any(len(s.name) == 28 and s.name.startswith(b"jDC") and s.comment.endswith(JDC)
                      for b in blocks for s in b.segs)
        ctx.meta["zpaq_journaling"] = journal
        made = _journal(data, blocks, ctx) if journal else _streaming(blocks, ctx)
        if not made and not ctx.entries:
            ctx.add_other("zpaq-archive", "zpaq")
            ctx.warn("zpaq: no file could be extracted")
        if whole == len(data) or (whole and not notes):
            ctx.consumed = whole


HANDLERS = [Zpaq]
