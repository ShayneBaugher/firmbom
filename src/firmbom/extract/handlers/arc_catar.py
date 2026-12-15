"""casync archives (``.catar``): a serialized directory tree (or single file), the format ``casync make x.catar dir`` writes.

Layout (casync ``caformat.h``, LGPL, read for the layout): a sequence of items, each ``{u64 size, u64 type}`` + body, all
little-endian, ``size`` counting the 16-byte header. A node is ``ENTRY`` (64 bytes: feature flags, mode, flags, uid, gid,
mtime), optional metadata items (``USER``, ``GROUP``, ``XATTR``, ``ACL_*``, ``FCAPS``, ``QUOTA_PROJID``, ``SELINUX``), then
``PAYLOAD`` (regular file contents), ``SYMLINK`` (NUL-terminated target) or ``DEVICE``; a directory instead holds
``FILENAME`` + nested node pairs, in order, closed by ``GOODBYE`` (a lookup table ending in a tail with the object
size and a marker). Sizes, ordering and the GOODBYE tail are checked; the format has no per-file checksum, so file contents
are as sound as the structure that frames them. Index files (``.caibx``/``.caidx``) are handled in ``arc_delta``.
"""

from __future__ import annotations

import stat
import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at

ENTRY = 0x1396FABCEA5BBB51
TYPES = {
    "USER": 0xF453131AAEEACCB3, "GROUP": 0x25EB6AC969396A52, "XATTR": 0xB8157091F80BC486,
    "ACL_USER": 0x297DC88B2EF12FAF, "ACL_GROUP": 0x36F2ACB56CB3DD0B, "ACL_GROUP_OBJ": 0x23047110441F38F3,
    "ACL_DEFAULT": 0xFE3EEDA6823C8CD0, "ACL_DEFAULT_USER": 0xBDF03DF9BD010A91, "ACL_DEFAULT_GROUP": 0xA0CB1168782D1F51,
    "FCAPS": 0xF7267DB0AFED0629, "QUOTA_PROJID": 0x161BAF2D8772A72B, "SELINUX": 0x46FAF0602FD26C59,
}
META = frozenset(TYPES.values())
SYMLINK = 0x664A6FB6830E0D6C
DEVICE = 0xAC3DACE369DFE643
PAYLOAD = 0x8B9E1D93D6DCFFC9
FILENAME = 0x6DBB6EBCB3161F0B
GOODBYE = 0xDFD35C5E8327C403
GOODBYE_TAIL = 0x57446FA533702943
MAX_DEPTH = 64
MAX_NAME = 256 + 16
MAX_META = 1 << 20


class CatarError(Exception):
    pass


class _Reader:
    def __init__(self, f, end: int, ctx: ExtractContext):
        self.f, self.end, self.ctx = f, end, ctx
        self.pos = 0

    def header(self) -> tuple[int, int]:
        if self.pos + 16 > self.end:
            raise CatarError("truncated item header")
        self.f.seek(self.pos)
        size, typ = struct.unpack("<QQ", self.f.read(16))
        if size < 16 or self.pos + size > self.end:
            raise CatarError(f"item at {self.pos} has size {size} outside the archive")
        return size, typ

    def small(self, size: int, cap: int) -> bytes:
        if size - 16 > cap:
            raise CatarError("item body too large")
        self.f.seek(self.pos + 16)
        return self.f.read(size - 16)


def _cstr(b: bytes) -> str:
    if not b.endswith(b"\x00") or b"\x00" in b[:-1]:
        raise CatarError("string not NUL-terminated")
    return b[:-1].decode("utf-8", "surrogateescape")


def _node(r: _Reader, path: str, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise CatarError("directory nesting too deep")
    ctx = r.ctx
    ctx.check()
    size, typ = r.header()
    if typ != ENTRY or size != 64:
        raise CatarError(f"expected an ENTRY at {r.pos}")
    r.f.seek(r.pos + 16)
    _flags, mode, _cflags, _uid, _gid, _mtime = struct.unpack("<6Q", r.f.read(48))
    r.pos += size
    mode &= 0xFFFF  # a u64 field; only the low 16 bits are file type and permissions
    kind = stat.S_IFMT(mode)
    while True:
        size, typ = r.header()
        if typ not in META:
            break
        r.pos += size
    if kind == stat.S_IFDIR:
        ctx.add_dir(path, mode=mode & 0o7777) if path else None
        prev = ""
        while True:
            size, typ = r.header()
            if typ == GOODBYE:
                _goodbye(r, size)
                return
            if typ != FILENAME:
                raise CatarError(f"directory member expected at {r.pos}")
            name = _cstr(r.small(size, MAX_NAME))
            if not name or "/" in name or name in (".", "..") or name <= prev:
                raise CatarError(f"bad or unordered member name {name!r}")
            prev = name
            r.pos += size
            _node(r, f"{path}/{name}" if path else name, depth + 1)
    elif kind == stat.S_IFREG:
        if typ != PAYLOAD:
            raise CatarError(f"regular file without PAYLOAD at {r.pos}")
        r.f.seek(r.pos + 16)
        ctx.add_file(path or "payload", r.f, mode=mode & 0o7777, length=size - 16)
        r.pos += size
    elif kind == stat.S_IFLNK:
        if typ != SYMLINK:
            raise CatarError(f"symlink without SYMLINK item at {r.pos}")
        ctx.add_symlink(path or "link", _cstr(r.small(size, 4096 + 1)))
        r.pos += size
    elif kind in (stat.S_IFBLK, stat.S_IFCHR):
        if typ != DEVICE or size != 32:
            raise CatarError(f"device node without DEVICE item at {r.pos}")
        ctx.add_other(path or "device", "device")
        r.pos += size
    else:  # fifo, socket: nothing follows
        ctx.add_other(path or "special", "fifo-or-socket")


def _goodbye(r: _Reader, size: int) -> None:
    if size < 16 + 24 or (size - 16 - 24) % 24:
        raise CatarError("bad GOODBYE size")
    r.f.seek(r.pos + size - 24)
    entry_off, tsize, marker = struct.unpack("<QQQ", r.f.read(24))
    if marker != GOODBYE_TAIL or tsize != size or entry_off > r.pos:
        raise CatarError("GOODBYE tail does not match")
    r.pos += size


class Catar(Handler):
    name = "catar"
    fmt = "casync-catar"
    magics = [(0, struct.pack("<QQ", 64, ENTRY))]
    carvable = False
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        h = read_at(f, offset, 80)
        if len(h) < 80:
            return None
        s0, t0, flags, mode = struct.unpack_from("<QQQQ", h)
        mode &= 0xFFFF
        if s0 != 64 or t0 != ENTRY or stat.S_IFMT(mode) not in (stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK):
            return None
        s1, t1 = struct.unpack_from("<QQ", h, 64)
        if t1 not in META | {PAYLOAD, FILENAME, GOODBYE, SYMLINK} or s1 < 16 or s1 > size - offset - 64:
            return None
        return self.match(offset, None, mode=mode, feature_flags=flags)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            end = (offset + length) if length is not None else f.seek(0, 2)
            r = _Reader(f, end, ctx)
            r.pos = offset
            try:
                _node(r, "", 0)
            except CatarError as e:
                if not ctx.entries:
                    raise NotThisFormat(str(e)) from None
                ctx.warn(f"catar damaged: {e}")
            except struct.error as e:
                raise NotThisFormat(str(e)) from None
            ctx.consumed = r.pos - offset
        ctx.meta["casync_feature_flags"] = m.info["feature_flags"]


HANDLERS = [Catar]
