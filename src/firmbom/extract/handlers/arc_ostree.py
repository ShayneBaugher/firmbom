"""OSTree repositories: the commit tree checked out of ``objects/``.

An OSTree repository is a directory, not a file, so there is no handler to hang this on: ``checkout_entries`` is the engine's
hook for a container (a scanned directory, an unpacked update) whose members include ``<repo>/objects/xx/yyyy.<type>``.
It returns new entries for the commit trees, placed in ``<repo>-checkout/<ref>/``.

Layout (libostree's public format documentation, "OSTree object types and GVariant formats"; GVariant serialization rules,
GLib's ``gvariant-serialisation``; the file-object checksum rule was fixed by experiment against ``ostree`` itself):

* ``.commit`` ``(a{sv}aya(say)sstayay)``: root dirtree and dirmeta checksums (32 bytes each), subject, timestamp (big endian).
* ``.dirtree`` ``(a(say)a(sayay))``: files (name, content checksum) and directories (name, dirtree, dirmeta checksums).
* ``.dirmeta`` ``(uuua(ayay))``: uid, gid, mode (big endian), xattrs.
* ``.filez`` (archive repositories): ``u32be n, u32 0, (tuuuusa(ayay)) of n bytes`` (size, uid, gid, mode, rdev,
  symlink target, xattrs) then the content as raw deflate. Its checksum is SHA-256 of ``u32be m, u32 0`` plus the
  ``(uuuusa(ayay))`` header (m bytes) plus the content, and must equal the object's name.
* ``.file`` (bare repositories): the content only, with owner and mode kept on the host file system, which blobs do not keep.

Every archive-mode object is accepted only when its SHA-256 equals its name (commits, trees and metadata: SHA-256 of the file).
Bare-repository files are emitted without that check and said so (their metadata is lost); the summary file is not read.

Static deltas (``deltas/<from[:2]>/<from[2:]>-<to>/superblock`` and the numbered part files, names in OSTree's "modified
base64" of the 32-byte checksums; a delta from nothing is ``deltas/<to[:2]>/<to[2:]>/``) are **named, not applied**: the part
payload is a bytecode of the libostree implementation (its own documentation calls the format an implementation detail), and
applying it needs the base commit's objects. What is read is the superblock, a GVariant
``(a{sv} t ay ay commit ay a(uayttay) a(yaytt))`` (``ostree-repo-static-delta-private.h``: metadata, timestamp, from, to, the new
commit, recursion, per-part entries, fallback objects). Checked: the directory name equals the superblock's from and to
checksums, the commit object's SHA-256 equals ``to``, every part file exists with the size and SHA-256 its entry states.
The result is a warning per delta (which commit it needs, whether that commit is in the repository, whether its parts are all
there) and one member ``<repo>-static-deltas.json``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import stat
import struct
import zlib
from pathlib import PurePosixPath
from typing import Callable

from ..base import Entry

OBJ = re.compile(r"^(?P<root>.*?)/?objects/(?P<a>[0-9a-f]{2})/(?P<b>[0-9a-f]{62})\.(?P<ext>commit|dirtree|dirmeta|filez|file)$")
MAX_TREE_ENTRIES = 500_000
MAX_DEPTH = 128


class OstreeError(Exception):
    pass


def _ow(n: int) -> int:
    return 1 if n < 1 << 8 else 2 if n < 1 << 16 else 4 if n < 1 << 32 else 8


def _off(buf: bytes, end: int, i: int, w: int) -> int:
    """Framing offset ``i`` (0 = the first variable-size member) of a container ending at ``end``."""
    p = end - w * (i + 1)
    if p < 0:
        raise OstreeError("framing offset outside the data")
    return int.from_bytes(buf[p:p + w], "little")


def _array_of_variable(buf: bytes) -> list[bytes]:
    """Elements of a GVariant array whose element type has variable size and alignment 1."""
    n = len(buf)
    if n == 0:
        return []
    w = _ow(n)
    last = int.from_bytes(buf[n - w:n], "little")
    if last > n - w or (n - last) % w:
        raise OstreeError("bad array framing")
    count = (n - last) // w
    if count > MAX_TREE_ENTRIES:
        raise OstreeError("too many elements")
    out, start = [], 0
    for i in range(count):
        end = int.from_bytes(buf[last + i * w:last + (i + 1) * w], "little")
        if end < start or end > last:
            raise OstreeError("bad element offset")
        out.append(buf[start:end])
        start = end
    return out


def _cstr(b: bytes) -> str:
    if not b.endswith(b"\x00") or b"\x00" in b[:-1]:
        raise OstreeError("string not NUL-terminated")
    return b[:-1].decode("utf-8", "surrogateescape")


def parse_dirtree(raw: bytes) -> tuple[list[tuple[str, str]], list[tuple[str, str, str]]]:
    n = len(raw)
    if n == 0:
        raise OstreeError("empty dirtree")
    w = _ow(n)
    files_end = int.from_bytes(raw[n - w:n], "little")
    if files_end > n - w:
        raise OstreeError("bad dirtree framing")
    files, dirs = [], []
    for el in _array_of_variable(raw[:files_end]):
        ew = _ow(len(el))
        s_end = int.from_bytes(el[-ew:], "little")
        ck = el[s_end:len(el) - ew]
        if len(ck) != 32:
            raise OstreeError("bad file checksum length")
        files.append((_cstr(el[:s_end]), ck.hex()))
    for el in _array_of_variable(raw[files_end:n - w]):
        ew = _ow(len(el))
        s_end = int.from_bytes(el[-ew:], "little")
        ay1_end = int.from_bytes(el[-2 * ew:-ew], "little")
        a, b = el[s_end:ay1_end], el[ay1_end:len(el) - 2 * ew]
        if len(a) != 32 or len(b) != 32:
            raise OstreeError("bad directory checksum length")
        dirs.append((_cstr(el[:s_end]), a.hex(), b.hex()))
    return files, dirs


def parse_commit(raw: bytes) -> dict:
    n = len(raw)
    w = _ow(n)
    if n < 6 * w + 8:
        raise OstreeError("commit too short")
    e = [_off(raw, n, i, w) for i in range(6)]
    if any(b < a for a, b in zip([0] + e, e)) or e[5] > n - 6 * w:
        raise OstreeError("bad commit framing")
    t_at = (e[4] + 7) & ~7
    if t_at + 8 > e[5]:
        raise OstreeError("bad commit timestamp position")
    tree, meta = raw[t_at + 8:e[5]], raw[e[5]:n - 6 * w]
    if len(tree) != 32 or len(meta) != 32:
        raise OstreeError("bad root checksum length")
    return {"subject": _cstr(raw[e[2]:e[3]]) if e[3] > e[2] else "", "timestamp": struct.unpack(">Q", raw[t_at:t_at + 8])[0],
            "parent": raw[e[0]:e[1]].hex(), "tree": tree.hex(), "meta": meta.hex()}


def parse_dirmeta(raw: bytes) -> int:
    if len(raw) < 12:
        raise OstreeError("dirmeta too short")
    return struct.unpack(">III", raw[:12])[2]


def parse_filez(raw: bytes, max_size: int) -> dict:
    if len(raw) < 8 + 26:
        raise OstreeError("filez too short")
    n = struct.unpack(">I", raw[:4])[0]
    if n < 26 or 8 + n > len(raw):
        raise OstreeError("bad filez header size")
    var = raw[8:8 + n]
    size, uid, gid, mode, rdev = struct.unpack(">QIIII", var[:24])
    w = _ow(n)
    s_end = int.from_bytes(var[-w:], "little")
    if s_end < 25 or s_end > n - w:
        raise OstreeError("bad filez framing")
    target = _cstr(var[24:s_end])
    xattrs = var[s_end:n - w]
    if size > max_size:
        raise OstreeError(f"file of {size} bytes exceeds the budget")
    d = zlib.decompressobj(-15)
    try:
        content = d.decompress(raw[8 + n:], size + 1) if not stat.S_ISLNK(mode) else b""
    except zlib.error as e:
        raise OstreeError(f"deflate: {e}") from None
    if len(content) != size and not stat.S_ISLNK(mode):
        raise OstreeError("content length differs from the header")
    hdr = _file_header(uid, gid, mode, rdev, var[24:s_end], xattrs)
    return {"mode": mode, "target": target, "content": content,
            "checksum": hashlib.sha256(struct.pack(">II", len(hdr), 0) + hdr + content).hexdigest()}


def _file_header(uid: int, gid: int, mode: int, rdev: int, target: bytes, xattrs: bytes) -> bytes:
    """The ``(uuuusa(ayay))`` serialization whose SHA-256 (with its size prefix and the content) names a file object."""
    body = struct.pack(">IIII", uid, gid, mode, rdev) + target + xattrs
    end_of_s = 16 + len(target)
    for w in (1, 2, 4, 8):
        if len(body) + w < 1 << (8 * w):
            return body + end_of_s.to_bytes(w, "little")
    raise OstreeError("header too large")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


DELTA = re.compile(r"^(?P<root>.*?)/?deltas/(?P<a>[^/]{2})/(?P<rest>[^/]+)/(?P<what>superblock|[0-9]{1,6})$")
MAX_DELTAS = 256
MAX_SUPERBLOCK = 8 << 20
MAX_PART_HASH = 256 << 20
_B64 = re.compile(r"^[A-Za-z0-9+_]{43}$")


def mbase64_to_hex(s: str) -> str | None:
    """A delta directory's checksum (OSTree's modified base64: ``/`` is ``_``, no padding) as hex."""
    if not _B64.match(s):
        return None
    try:
        raw = base64.b64decode(s.replace("_", "/") + "=", validate=True)
    except ValueError:
        return None
    return raw.hex() if len(raw) == 32 else None


def delta_names(a: str, rest: str) -> tuple[str, str] | None:
    """(from, to) hex of a delta directory ``deltas/<a>/<rest>``; from is "" for a delta from nothing."""
    full = a + rest
    if "-" in full:
        left, _, right = full.partition("-")
        f, t = mbase64_to_hex(left), mbase64_to_hex(right)
        return (f, t) if f and t else None
    t = mbase64_to_hex(full)
    return ("", t) if t else None


def _align8(x: int) -> int:
    return (x + 7) & ~7


def parse_superblock(raw: bytes) -> dict:
    """The delta superblock (see the module docstring): from, to, timestamp, the new commit, the part entries."""
    n = len(raw)
    if n < 64 or n > MAX_SUPERBLOCK:
        raise OstreeError("superblock size")
    if raw[:8] in (b"OSTSGNDT", b"TDNGSTSO"):
        raise OstreeError("signed superblock (signatures are not read)")
    w = _ow(n)
    e = [_off(raw, n, i, w) for i in range(6)]
    end = n - 6 * w
    ts = _align8(e[0])
    if any(b < a for a, b in zip(e, e[1:])) or e[5] > end or ts + 8 > e[1] or e[0] > e[1]:
        raise OstreeError("bad superblock framing")
    frm, to = raw[ts + 8:e[1]], raw[e[1]:e[2]]
    if len(frm) not in (0, 32) or len(to) != 32:
        raise OstreeError("bad checksum length in the superblock")
    commit = raw[_align8(e[2]):e[3]]
    little = not raw[:e[0]].split(b"ostree.endianness\x00", 1)[-1].lstrip(b"\x00").startswith(b"B")
    order = "little" if little else "big"
    ent = raw[_align8(e[4]):e[5]]
    parts: list[dict] = []
    if ent:
        m = len(ent)
        ew = _ow(m)
        last = int.from_bytes(ent[m - ew:], "little")
        if last > m - ew or (m - last) % ew or (m - last) // ew > MAX_DELTAS * 64:
            raise OstreeError("bad part-entry framing")
        start = 0
        for i in range((m - last) // ew):
            stop = int.from_bytes(ent[last + i * ew:last + (i + 1) * ew], "little")
            if stop < start or stop > last:
                raise OstreeError("bad part-entry offset")
            el = ent[start:stop]
            start = _align8(stop)
            xw = _ow(len(el))
            ay_end = int.from_bytes(el[-xw:], "little")
            a = _align8(ay_end)
            if len(el) < 4 + xw or ay_end < 4 or a + 16 > len(el) - xw:
                raise OstreeError("bad part entry")
            objs = el[a + 16:len(el) - xw]
            parts.append({"checksum": el[4:ay_end].hex(), "size": int.from_bytes(el[a:a + 8], order),
                          "usize": int.from_bytes(el[a + 8:a + 16], order), "objects": len(objs) // 33})
    fb = raw[_align8(e[5]):end]
    fallback = 0
    if fb:
        fw = _ow(len(fb))
        last = int.from_bytes(fb[-fw:], "little")
        fallback = (len(fb) - last) // fw if 0 < last <= len(fb) - fw else 0
    return {"from": frm.hex(), "to": to.hex(), "timestamp": struct.unpack(">Q", raw[ts:ts + 8])[0],
            "commit": commit, "parts": parts, "fallback_objects": fallback, "recursion_bytes": e[4] - e[3]}


def static_deltas(entries: list[Entry], blob_path: Callable[[str], object],
                  commits_of: Callable[[str], set[str]]) -> tuple[list[tuple[str, dict]], list[str]]:
    """The static deltas among ``entries``: (repository root, record) each (see the module docstring) and the warnings
    naming them."""
    found: dict[tuple[str, str, str], dict[str, Entry]] = {}
    for e in entries:
        if e.kind != "file" or not e.sha256 or "deltas/" not in e.rel:
            continue
        m = DELTA.match(e.rel)
        if m:
            found.setdefault((m["root"], m["a"], m["rest"]), {})[m["what"]] = e
    records: list[tuple[str, dict]] = []
    warns: list[str] = []
    for (root, a, rest), files in sorted(found.items()):
        if len(records) >= MAX_DELTAS:
            warns.append(f"more than {MAX_DELTAS} static deltas; the rest are not listed")
            break
        where = f"{root + '/' if root else ''}deltas/{a}/{rest}"
        names = delta_names(a, rest)
        sb = files.get("superblock")
        if names is None or sb is None:
            warns.append(f"static delta {where}: "
                         + ("name is not a pair of checksums" if names is None else "no superblock file"))
            continue
        rec: dict = {"path": where, "from": names[0], "to": names[1], "from_scratch": not names[0]}
        try:
            with open(blob_path(sb.sha256), "rb") as f:
                info = parse_superblock(f.read(MAX_SUPERBLOCK + 1))
        except (OstreeError, OSError, struct.error, ValueError, IndexError) as ex:
            rec["status"] = f"superblock not read: {ex}"
            records.append((root, rec))
            warns.append(f"static delta {where}: named from its directory only, superblock not read: {ex}")
            continue
        problems = []
        if (info["from"], info["to"]) != names:
            problems.append("directory name and superblock name different commits")
        if _sha(info["commit"]) != info["to"]:
            problems.append("the commit in the superblock does not match its checksum")
        for i, part in enumerate(info["parts"]):
            pe = files.get(str(i))
            if pe is None:
                problems.append(f"part {i} is missing")
                continue
            if pe.size != part["size"]:
                problems.append(f"part {i} has {pe.size} bytes, the superblock says {part['size']}")
            elif pe.size <= MAX_PART_HASH:
                with open(blob_path(pe.sha256), "rb") as f:
                    if hashlib.sha256(f.read()).hexdigest() != part["checksum"]:
                        problems.append(f"part {i} does not match its checksum")
        rec.update(timestamp=info["timestamp"], parts=len(info["parts"]), part_bytes=sum(p["size"] for p in info["parts"]),
                   uncompressed_bytes=sum(p["usize"] for p in info["parts"]), objects=sum(p["objects"] for p in info["parts"]),
                   fallback_objects=info["fallback_objects"], problems=problems,
                   base_in_repository=(info["from"] in commits_of(root)) if info["from"] else None)
        rec["status"] = "named, not applied" if not problems else "named, not applied; inconsistent: " + "; ".join(problems)
        records.append((root, rec))
        if info["from"]:
            need = (f"needs base commit {info['from'][:12]} "
                    + ("(present in this repository)" if rec["base_in_repository"] else "(not in this repository)"))
        else:
            need = "is from nothing (needs no base commit)"
        warns.append(f"static delta {info['from'][:12] or 'none'} -> {info['to'][:12]} in {where}: {need}; "
                     f"{len(info['parts'])} part(s), {rec['objects']} object(s); the delta is not applied"
                     + ("; " + "; ".join(problems) if problems else ""))
    return records, warns


def checkout_entries(entries: list[Entry], blob_path: Callable[[str], object], store, max_bytes: int | None = None,
                     ) -> tuple[list[Entry], list[str]]:
    """New entries for every OSTree commit found in ``entries`` (see the module docstring), and warnings."""
    new, warns = _checkout(entries, blob_path, store, max_bytes)
    ids: dict[str, set[str]] = {}

    def commits_of(root: str) -> set[str]:
        if not ids:
            for e in entries:
                m = OBJ.match(e.rel) if e.kind == "file" and e.rel.endswith(".commit") else None
                if m:
                    ids.setdefault(m["root"], set()).add(m["a"] + m["b"])
            ids.setdefault("", set())
        return ids.get(root, set())

    records, delta_warns = static_deltas(entries, blob_path, commits_of)
    for root in sorted({r for r, _ in records}):
        data = json.dumps({"static_deltas": [rec for r, rec in records if r == root]}, indent=1, sort_keys=True).encode()
        sha, size = store.put_bytes(data)
        rel = f"{root}-static-deltas.json" if root else "ostree-static-deltas.json"
        if not any(e.rel == rel for e in entries):
            new.append(Entry(rel, "file", sha256=sha, size=size))
    return new, warns + delta_warns


def _checkout(entries: list[Entry], blob_path: Callable[[str], object], store, max_bytes: int | None = None,
              ) -> tuple[list[Entry], list[str]]:
    repos: dict[str, dict[str, tuple[str, Entry]]] = {}
    refs: dict[str, dict[str, Entry]] = {}
    for e in entries:
        if e.kind != "file" or not e.sha256:
            continue
        m = OBJ.match(e.rel)
        if m:
            repos.setdefault(m["root"], {})[m["a"] + m["b"]] = (m["ext"], e)
            continue
        r = re.match(r"^(?P<root>.*?)/?refs/(?:heads|remotes)/(?P<ref>.+)$", e.rel)
        if r:
            refs.setdefault(r["root"], {})[r["ref"]] = e
    out: list[Entry] = []
    warns: list[str] = []
    budget = [max_bytes if max_bytes is not None else 1 << 40]
    for root in sorted(repos):
        objs = repos[root]
        commits = {i: e for i, (x, e) in objs.items() if x == "commit"}
        targets: dict[str, str] = {}
        for ref, e in sorted(refs.get(root, {}).items()):
            try:
                cid = open(blob_path(e.sha256), "rb").read(128).decode("ascii").strip()
            except (OSError, UnicodeDecodeError):
                continue
            if cid in commits:
                targets[ref] = cid
        for cid in sorted(commits):
            if cid not in targets.values():
                targets[cid[:12]] = cid
        base = (root + "-checkout") if root else "ostree-checkout"
        for ref, cid in sorted(targets.items()):
            try:
                _one_commit(f"{base}/{ref}", cid, objs, blob_path, store, out, warns, budget)
            except OstreeError as ex:
                warns.append(f"ostree {root or '.'} commit {cid[:12]}: {ex}")
    seen = {e.rel for e in entries}
    unique: list[Entry] = []
    for e in out:  # ancestor directories are emitted once per commit: keep the first, and none that already exist
        if e.kind == "dir" and e.rel in seen:
            continue
        seen.add(e.rel)
        unique.append(e)
    return unique, warns


def _read(obj: tuple[str, Entry], blob_path, limit: int = 1 << 28) -> bytes:
    with open(blob_path(obj[1].sha256), "rb") as f:
        return f.read(limit)


def _one_commit(prefix: str, cid: str, objs, blob_path, store, out: list[Entry], warns: list[str], budget: list[int]) -> None:
    raw = _read(objs[cid], blob_path)
    if _sha(raw) != cid:
        raise OstreeError("commit object does not match its checksum")
    c = parse_commit(raw)
    count = [0]
    unverified = [0]

    def meta_mode(mid: str) -> int | None:
        o = objs.get(mid)
        if o is None or o[0] != "dirmeta":
            return None
        r = _read(o, blob_path)
        return parse_dirmeta(r) if _sha(r) == mid else None

    def walk(tid: str, mid: str, path: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise OstreeError("tree too deep")
        o = objs.get(tid)
        if o is None or o[0] != "dirtree":
            warns.append(f"{path}: dirtree {tid[:12]} is not in the repository")
            return
        r = _read(o, blob_path)
        if _sha(r) != tid:
            warns.append(f"{path}: dirtree {tid[:12]} does not match its checksum")
            return
        mode = meta_mode(mid)
        out.append(Entry(path, "dir", mode=None if mode is None else mode & 0o7777))
        files, dirs = parse_dirtree(r)
        for name, ck in files:
            count[0] += 1
            if count[0] > MAX_TREE_ENTRIES:
                raise OstreeError("too many files")
            if not name or "/" in name or name in (".", ".."):
                raise OstreeError(f"bad file name {name!r}")
            fo = objs.get(ck)
            if fo is None or fo[0] not in ("filez", "file"):
                warns.append(f"{path}/{name}: content object {ck[:12]} is not in the repository")
                continue
            data = _read(fo, blob_path, 1 << 31)
            if fo[0] == "filez":
                try:
                    fz = parse_filez(data, budget[0])
                except OstreeError as ex:
                    warns.append(f"{path}/{name}: {ex}")
                    continue
                if fz["checksum"] != ck:
                    warns.append(f"{path}/{name}: object does not match its checksum: not extracted")
                    continue
                m = fz["mode"]
                if stat.S_ISLNK(m):
                    out.append(Entry(f"{path}/{name}", "symlink", target=fz["target"], mode=m & 0o7777))
                    continue
                content = fz["content"]
                mode_out = m & 0o7777
            else:
                content, mode_out = data, None
                unverified[0] += 1
            if len(content) > budget[0]:
                raise OstreeError("extraction budget exhausted")
            budget[0] -= len(content)
            sha, size = store.put_bytes(content)
            out.append(Entry(f"{path}/{name}", "file", sha256=sha, size=size, mode=mode_out))
        for name, t2, m2 in dirs:
            if not name or "/" in name or name in (".", ".."):
                raise OstreeError(f"bad directory name {name!r}")
            walk(t2, m2, f"{path}/{name}", depth + 1)

    ancestors = []
    parent = str(PurePosixPath(prefix).parent)
    while parent not in ("", "."):
        ancestors.append(parent)
        parent = str(PurePosixPath(parent).parent)
    out.extend(Entry(a, "dir") for a in reversed(ancestors))  # shallowest first: a member is attached under its parent
    walk(c["tree"], c["meta"], prefix, 0)
    if unverified[0]:
        warns.append(f"{prefix}: {unverified[0]} bare-repository file(s) emitted without a checksum check "
                     "(owner, mode and symlinks are not kept)")
