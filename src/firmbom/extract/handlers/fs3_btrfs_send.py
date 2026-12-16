"""btrfs send streams (``btrfs send -f``, versions 1 and 2): the subvolume or snapshot they carry, rebuilt.

A send stream is a sequence of commands ("create file", "write data at offset", "rename", "set mode" ...) that
recreates a read-only subvolume on a receiving btrfs. Layout (public: kernel ``fs/btrfs/send.h``, btrfs-progs
``common/send-stream.c``): the 13-byte magic ``btrfs-stream\\0`` and a u32 version, then commands of a u32 payload
length, a u16 command number, a u32 CRC32C of the command, and a payload of type-length-value attributes (u16 type,
u16 length, data). A stream ends with an END command; several streams may follow one another in a file.

The commands are replayed into an in-memory tree of directories, files (content in scratch files), symlinks, hard
links, devices, pipes and sockets; the tree is emitted when the stream ends. Ownership, times and extended
attributes are recorded on the entries they belong to as metadata, not applied. The CRC32C is not checked (no
dependency for it): damage shows up as an unreadable command or a short file.

An incremental stream (``-p parent``) only holds the changes since its parent snapshot, which is not in the file:
what the stream creates or rewrites is emitted, files it only touches are listed as ``partial`` and the parent is
named in a warning. Streams that clone from other subvolumes read the cloned range as zeros (the source is not here).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

from ..base import Handler, NotThisFormat, read_at
from .partitions import file_end

MAGIC = b"btrfs-stream\0"
MAX_CMD = 64 << 20
MAX_NODES = 1_000_000
(SUBVOL, SNAPSHOT, MKFILE, MKDIR, MKNOD, MKFIFO, MKSOCK, SYMLINK, RENAME, LINK, UNLINK, RMDIR, SET_XATTR,
 REMOVE_XATTR, WRITE, CLONE, TRUNCATE, CHMOD, CHOWN, UTIMES, END, UPDATE_EXTENT, FALLOCATE, FILEATTR,
 ENCODED_WRITE, ENABLE_VERITY) = range(1, 27)
(A_UUID, A_CTRANSID, A_INO, A_SIZE, A_MODE, A_UID, A_GID, A_RDEV, A_CTIME, A_MTIME, A_ATIME, A_OTIME, A_XNAME,
 A_XDATA, A_PATH, A_PATH_TO, A_PATH_LINK, A_OFFSET, A_DATA, A_CLONE_UUID, A_CLONE_CTRANSID, A_CLONE_PATH,
 A_CLONE_OFFSET, A_CLONE_LEN) = range(1, 25)
_S_IFMT, _S_IFDIR, _S_IFREG, _S_IFLNK = 0o170000, 0o040000, 0o100000, 0o120000


class StreamError(Exception):
    pass


@dataclass
class _Node:
    kind: str  # file, dir, symlink, other
    mode: int | None = None
    target: str = ""
    what: str = ""
    tmp: Path | None = None
    size: int = 0
    partial: bool = False
    meta: dict = field(default_factory=dict)


def parse_header(f, offset: int) -> int | None:
    """The stream version, or None when there is no btrfs stream at ``offset``."""
    h = read_at(f, offset, 17)
    if len(h) < 17 or h[:13] != MAGIC:
        return None
    v = struct.unpack_from("<I", h, 13)[0]
    return v if 1 <= v <= 3 else None


def _attrs(payload: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    pos = 0
    while pos + 4 <= len(payload):
        t, n = struct.unpack_from("<HH", payload, pos)
        pos += 4
        if pos + n > len(payload):
            raise StreamError("attribute runs past its command")
        out.setdefault(t, payload[pos:pos + n])
        pos += n
    return out


def _u64(a: dict[int, bytes], t: int, default: int = 0) -> int:
    v = a.get(t)
    return struct.unpack_from("<Q", v)[0] if v is not None and len(v) >= 8 else default


def _path(a: dict[int, bytes], t: int = A_PATH) -> str:
    v = a.get(t)
    if v is None:
        raise StreamError("command without a path")
    s = v.decode("utf-8", "surrogateescape")
    parts = [p for p in s.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise StreamError("path leaves the subvolume")
    return "/".join(parts)


class _Replay:
    def __init__(self, ctx):
        self.ctx = ctx
        self.nodes: dict[str, _Node] = {}
        self.root = _Node("dir")
        self.subvols: list[dict] = []
        self.parents: list[str] = []
        self.cap = max(0, ctx.budget_bytes)
        self.count = 0

    def _new(self, path: str, node: _Node) -> _Node:
        if len(self.nodes) >= MAX_NODES:
            raise StreamError("too many entries")
        self.nodes[path] = node
        return node

    def _get(self, path: str) -> _Node:
        if not path:  # the subvolume's own directory: mode and owner are set on it, it is not an entry
            return self.root
        n = self.nodes.get(path)
        if n is None:  # a file of the parent snapshot, touched by an incremental stream
            n = self._new(path, _Node("file", partial=True))
        return n

    def _scratch(self, n: _Node) -> Path:
        if n.tmp is None:
            n.tmp = self.ctx.tempdir() / f"f{self.count}.bin"
            self.count += 1
            n.tmp.write_bytes(b"")
        return n.tmp

    def _write(self, n: _Node, off: int, data: bytes) -> None:
        if off + len(data) > self.cap:
            raise StreamError("file larger than the output budget")
        with open(self._scratch(n), "r+b") as fh:
            fh.seek(off)
            fh.write(data)
        n.size = max(n.size, off + len(data))

    def _rename_tree(self, old: str, new: str) -> None:
        moved = {p: n for p, n in self.nodes.items() if p == old or p.startswith(old + "/")}
        for p in moved:
            del self.nodes[p]
        for p, n in moved.items():
            self.nodes[new + p[len(old):]] = n

    def do(self, cmd: int, a: dict[int, bytes]) -> None:
        if cmd in (SUBVOL, SNAPSHOT):
            info = {"name": a.get(A_PATH, b"").decode("utf-8", "replace"), "uuid": a.get(A_UUID, b"").hex(),
                    "ctransid": _u64(a, A_CTRANSID)}
            if cmd == SNAPSHOT:
                info["parent_uuid"] = a.get(A_CLONE_UUID, b"").hex()
                self.parents.append(info["parent_uuid"])
            self.subvols.append(info)
        elif cmd == MKFILE:
            self._new(_path(a), _Node("file"))
        elif cmd == MKDIR:
            self._new(_path(a), _Node("dir"))
        elif cmd in (MKNOD, MKFIFO, MKSOCK):
            what = {MKNOD: "device", MKFIFO: "fifo", MKSOCK: "socket"}[cmd]
            n = self._new(_path(a), _Node("other", what=what))
            if cmd == MKNOD:
                n.meta["rdev"] = _u64(a, A_RDEV)
        elif cmd == SYMLINK:
            self._new(_path(a), _Node("symlink", target=a.get(A_PATH_LINK, b"").decode("utf-8", "surrogateescape")))
        elif cmd == RENAME:
            old, new = _path(a), _path(a, A_PATH_TO)
            if old in self.nodes or any(p.startswith(old + "/") for p in self.nodes):
                self._rename_tree(old, new)
        elif cmd == LINK:
            target = self._get(_path(a, A_PATH_LINK))
            self.nodes[_path(a)] = target
        elif cmd in (UNLINK, RMDIR):
            self.nodes.pop(_path(a), None)
        elif cmd == WRITE:
            self._write(self._get(_path(a)), _u64(a, A_OFFSET), a.get(A_DATA, b""))
        elif cmd == ENCODED_WRITE:
            raise StreamError("encoded (compressed) writes of a version 2 stream are not read")
        elif cmd == CLONE:
            n = self._get(_path(a))
            off, ln = _u64(a, A_OFFSET), _u64(a, A_CLONE_LEN)
            if off + ln > self.cap:
                raise StreamError("clone range larger than the output budget")
            n.size = max(n.size, off + ln)
            n.partial = True
            n.meta["clone_ranges_unread"] = True
            with open(self._scratch(n), "r+b") as fh:
                fh.truncate(max(n.size, fh.seek(0, 2)))
        elif cmd == TRUNCATE:
            n = self._get(_path(a))
            size = _u64(a, A_SIZE)
            if size > self.cap:
                raise StreamError("file larger than the output budget")
            with open(self._scratch(n), "r+b") as fh:
                fh.truncate(size)
            n.size = size
        elif cmd == FALLOCATE:
            n = self._get(_path(a))
            if _u64(a, A_OFFSET) + _u64(a, A_SIZE) > self.cap:
                raise StreamError("file larger than the output budget")
        elif cmd == CHMOD:
            self._get(_path(a)).mode = _u64(a, A_MODE) & 0o7777
        elif cmd == CHOWN:
            n = self._get(_path(a))
            n.meta["uid"], n.meta["gid"] = _u64(a, A_UID), _u64(a, A_GID)
        elif cmd == SET_XATTR:
            n = self._get(_path(a))
            n.meta.setdefault("xattrs", {})[a.get(A_XNAME, b"").decode("utf-8", "replace")] = a.get(A_XDATA, b"").hex()
        elif cmd == REMOVE_XATTR:
            self._get(_path(a)).meta.get("xattrs", {}).pop(a.get(A_XNAME, b"").decode("utf-8", "replace"), None)
        # UTIMES, UPDATE_EXTENT, FILEATTR, ENABLE_VERITY and unknown commands carry nothing the tree needs


def _stream(f, pos: int, end: int, rp: _Replay) -> int:
    """Replay one stream starting at ``pos`` (its magic); the position after its END command."""
    pos += 17
    while True:
        h = read_at(f, pos, 10)
        if len(h) < 10:
            raise StreamError("stream ends without an END command")
        n, cmd, _crc = struct.unpack("<IHI", h)
        if n > MAX_CMD or pos + 10 + n > end:
            raise StreamError(f"command {cmd} runs past the end of the file")
        pos += 10 + n
        if cmd == END:
            return pos
        rp.ctx.check()
        rp.do(cmd, _attrs(read_at(f, pos - n, n)))


class BtrfsSend(Handler):
    name = "btrfs-send"
    fmt = "btrfs-send"
    magics = [(0, MAGIC)]
    priority = 60
    is_filesystem = True
    isolate = True

    def probe(self, f, offset, size):
        v = parse_header(f, offset)
        return None if v is None else self.match(offset, None, version=v)

    def extract(self, src, offset, length, ctx, m):
        f = open(src, "rb")
        try:
            end = file_end(f, offset, length)
            rp = _Replay(ctx)
            pos, streams = offset, 0
            try:
                while parse_header(f, pos) is not None and streams < 64:
                    pos = _stream(f, pos, end, rp)
                    streams += 1
            except StreamError as e:
                ctx.warn(f"btrfs send stream: {e}; what was replayed so far is kept")
            except (struct.error, OSError) as e:
                ctx.warn(f"btrfs send stream: unreadable ({e}); what was replayed so far is kept")
            if not streams and not rp.nodes:
                raise NotThisFormat("no complete btrfs send stream")
            self._emit(ctx, rp)
            ctx.consumed = pos - offset
            ctx.meta["btrfs_send"] = {"version": m.info["version"], "streams": streams, "subvolumes": rp.subvols}
        finally:
            f.close()

    @staticmethod
    def _emit(ctx, rp: _Replay) -> None:
        partial = [p for p, n in rp.nodes.items() if n.partial]
        if rp.parents and any(rp.parents):
            ctx.warn("btrfs send: incremental stream; its parent snapshot "
                     f"{', '.join(sorted(p for p in rp.parents if p))} is not in this file, so only the changes "
                     f"are listed ({len(partial)} file(s) partial)")
        seen: set[str] = set()
        for path in sorted(rp.nodes):
            n = rp.nodes[path]
            parts = path.split("/")
            for i in range(1, len(parts)):
                d = "/".join(parts[:i])
                if d not in seen and d not in rp.nodes:
                    ctx.add_dir(d)
                    seen.add(d)
            seen.add(path)
            meta = dict(n.meta)
            if n.partial:
                meta["partial"] = True
            if n.kind == "dir":
                ctx.add_dir(path, mode=n.mode)
            elif n.kind == "symlink":
                ctx.add_symlink(path, n.target, meta=meta)
            elif n.kind == "other":
                ctx.add_other(path, n.what, mode=n.mode)
            else:
                ctx.add_file(path, n.tmp if n.tmp else b"", mode=n.mode, meta=meta)


HANDLERS = [BtrfsSend]
