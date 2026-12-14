"""IzPack installers (an executable jar): the zip is unpacked and the packs inside it are walked.

An IzPack installer is a jar whose ``resources/info`` is a serialized ``Info`` (application name, version, URL) and
whose ``resources/packs.info`` is a serialized list of ``PackInfo``: for each pack, the ``PackFile`` entries
(``targetPath``, ``size``, ``length``, ``streamOffset``). The pack bytes themselves are the jar members
``resources/packs/pack-<name>``: one stream per pack, uncompressed or (``compressionFormat`` deflate / bzip2)
compressed as a whole, from which every file is a slice at ``streamOffset``. The jar members are unpacked by the zip
handler; this handler then reads the two serialized objects with a small Java-serialization reader, replaces each
pack with the files it holds (under ``izpack/<pack>/<target path>``) and records the application and the IzPack
version (the jar manifest's ``Created-By``). Pack200-compressed jars and compression formats other than deflate and
bzip2 are reported as unread and the raw pack is kept.
"""

from __future__ import annotations

import bz2
import re
import struct
import zlib

from ..base import Handler, NotThisFormat, read_at
from .archives import Zip

MAX_OBJECTS = 2_000_000
MAX_DEPTH = 64
MAX_PACK_FILES = 500_000


class JavaSerError(ValueError):
    pass


class JavaObj(dict):
    """A deserialized object: its fields by name, ``_class`` and the annotation items its writeObject wrote."""

    cls = ""
    annot: list


class _ClassDesc:
    def __init__(self, name, flags, fields, super_):
        self.name, self.flags, self.fields, self.super = name, flags, fields, super_


class JavaSerReader:
    """Just enough of the Java object serialization stream to read IzPack's Info and PackInfo objects."""

    def __init__(self, data: bytes):
        self.d = data
        self.p = 0
        self.handles: list = []
        self.count = 0

    def _need(self, n: int) -> None:
        if self.p + n > len(self.d):
            raise JavaSerError("truncated")

    def u8(self):
        self._need(1)
        v = self.d[self.p]
        self.p += 1
        return v

    def u16(self):
        self._need(2)
        v = struct.unpack_from(">H", self.d, self.p)[0]
        self.p += 2
        return v

    def u32(self):
        self._need(4)
        v = struct.unpack_from(">I", self.d, self.p)[0]
        self.p += 4
        return v

    def utf(self) -> str:
        n = self.u16()
        self._need(n)
        s = self.d[self.p:self.p + n].decode("utf-8", "replace")
        self.p += n
        return s

    def read_stream(self):
        if self.d[:4] != b"\xac\xed\x00\x05":
            raise JavaSerError("not a serialization stream")
        self.p = 4
        return self.content(0)

    def _new(self, obj):
        self.count += 1
        if self.count > MAX_OBJECTS:
            raise JavaSerError("too many objects")
        self.handles.append(obj)
        return len(self.handles) - 1

    def content(self, depth: int):
        if depth > MAX_DEPTH:
            raise JavaSerError("nesting too deep")
        tc = self.u8()
        if tc == 0x70:
            return None
        if tc == 0x71:
            h = self.u32() - 0x7E0000
            if not 0 <= h < len(self.handles):
                raise JavaSerError("bad handle")
            return self.handles[h]
        if tc == 0x74:
            s = self.utf()
            self._new(s)
            return s
        if tc == 0x7C:
            n = struct.unpack_from(">Q", self.d, self.p)[0] if self.p + 8 <= len(self.d) else 0
            self.p += 8
            if n > 1 << 24:
                raise JavaSerError("long string")
            self._need(n)
            s = self.d[self.p:self.p + n].decode("utf-8", "replace")
            self.p += n
            self._new(s)
            return s
        if tc in (0x72, 0x7D):
            return self._classdesc(tc, depth)
        if tc == 0x73:
            return self._object(depth)
        if tc == 0x75:
            return self._array(depth)
        if tc == 0x7E:  # enum
            desc = self.content(depth + 1)
            idx = self._new(None)
            name = self.content(depth + 1)
            self.handles[idx] = ("enum", name)
            return self.handles[idx]
        if tc == 0x76:  # class
            desc = self.content(depth + 1)
            self._new(desc)
            return desc
        if tc == 0x79:
            self.handles.clear()
            return self.content(depth)
        if tc in (0x77, 0x7A):
            n = self.u8() if tc == 0x77 else self.u32()
            self._need(n)
            b = self.d[self.p:self.p + n]
            self.p += n
            return ("block", b)
        raise JavaSerError(f"unsupported type code {tc:#x}")

    def _classdesc(self, tc: int, depth: int):
        if tc == 0x7D:
            raise JavaSerError("proxy class")
        name = self.utf()
        self._need(9)
        self.p += 8
        flags = self.u8()
        n = self.u16()
        fields = []
        desc = _ClassDesc(name, flags, fields, None)
        self._new(desc)
        for _ in range(n):
            tcode = chr(self.u8())
            fname = self.utf()
            if tcode in "L[":
                self.content(depth + 1)  # the field's class name string
            fields.append((tcode, fname))
        while True:  # class annotation
            if self.d[self.p:self.p + 1] == b"\x78":
                self.p += 1
                break
            self.content(depth + 1)
        sup = self.content(depth + 1)
        desc.super = sup if isinstance(sup, _ClassDesc) else None
        return desc

    def _values(self, desc: _ClassDesc, obj: JavaObj, depth: int) -> None:
        if desc.super is not None:
            self._values(desc.super, obj, depth)
        if desc.flags & 0x02:  # SC_SERIALIZABLE: field values
            for tcode, fname in desc.fields:
                if tcode in "ZB":
                    v = self.u8()
                elif tcode in "CS":
                    v = self.u16()
                elif tcode in "IF":
                    v = self.u32()
                elif tcode in "JD":
                    self._need(8)
                    v = struct.unpack_from(">Q", self.d, self.p)[0]
                    self.p += 8
                else:
                    v = self.content(depth + 1)
                obj[fname] = v
        if desc.flags & 0x01 or desc.flags & 0x04:  # writeObject data / externalizable block data
            while True:
                if self.d[self.p:self.p + 1] == b"\x78":
                    self.p += 1
                    break
                obj.annot.append(self.content(depth + 1))

    def _object(self, depth: int):
        desc = self.content(depth + 1)
        if not isinstance(desc, _ClassDesc):
            raise JavaSerError("object without class")
        obj = JavaObj()
        obj.cls = desc.name
        obj.annot = []
        self._new(obj)
        self._values(desc, obj, depth)
        return obj

    def _array(self, depth: int):
        desc = self.content(depth + 1)
        n = self.u32()
        if n > 1 << 24 or not isinstance(desc, _ClassDesc):
            raise JavaSerError("bad array")
        arr: list = []
        self._new(arr)
        t = desc.name[1:2]
        for _ in range(n):
            if t in "ZB":
                arr.append(self.u8())
            elif t in "CS":
                arr.append(self.u16())
            elif t in "IF":
                arr.append(self.u32())
            elif t in "JD":
                self._need(8)
                arr.append(struct.unpack_from(">Q", self.d, self.p)[0])
                self.p += 8
            else:
                arr.append(self.content(depth + 1))
        return arr


def _signed(v: int, bits: int) -> int:
    return v - (1 << bits) if v >= 1 << (bits - 1) else v


def read_info(data: bytes) -> dict[str, str]:
    """appName / appVersion / appURL of the serialized ``Info``, read leniently (the object is only partly parsed
    when a later field uses a type the reader does not know)."""
    out: dict[str, str] = {}
    r = JavaSerReader(data)
    try:
        obj = r.read_stream()
    except (JavaSerError, struct.error, IndexError):
        obj = None
    if isinstance(obj, JavaObj):
        for k in ("appName", "appVersion", "appURL", "compressionFormat"):
            v = obj.get(k)
            if isinstance(v, str):
                out[k] = v
        return out
    # fall back to the class descriptor order: the string fields come first, in alphabetical order
    m = re.search(rb"\x74\x00([\x01-\x80])([\x20-\x7e]+)", data)
    if m:
        out.setdefault("appName", m.group(2)[:m.group(1)[0]].decode("latin-1"))
    return out


def read_pack_files(data: bytes) -> list[tuple[str, dict]]:
    """[(pack name, {files: [PackFile fields]})] from ``packs.info``."""
    r = JavaSerReader(data)
    top = r.read_stream()
    packs: list[tuple[str, list[dict]]] = []

    def pack_files(info: JavaObj) -> list[dict]:
        out: list[dict] = []
        files = info.get("files")
        items = []
        if isinstance(files, JavaObj):
            ann = files.annot
            # HashMap annotation: block(buckets, size), then key, value, ...
            vals = [a for a in ann if not (isinstance(a, tuple) and a and a[0] == "block")]
            items = vals[1::2] if files.cls.endswith("Map") or len(vals) % 2 == 0 else vals
            items = [v for v in vals if isinstance(v, JavaObj) and v.cls.endswith("PackFile")] or items
        for pf in items:
            if not isinstance(pf, JavaObj):
                continue
            out.append({
                "target": pf.get("targetPath") or pf.get("relativePath") or "",
                "relative": pf.get("relativePath") or "",
                "size": pf.get("size", 0), "length": pf.get("length", 0), "offset": pf.get("streamOffset", 0),
                "is_dir": bool(pf.get("isDirectory", 0)), "pack200": pf.get("pack200Jar", 0),
                "linked": pf.get("linkedPackFile") is not None})
            if len(out) > MAX_PACK_FILES:
                raise JavaSerError("too many pack files")
        return out

    if isinstance(top, JavaObj):
        for item in top.annot:
            if isinstance(item, JavaObj) and item.cls.endswith("PackInfo"):
                pack = item.get("pack")
                name = pack.get("name") if isinstance(pack, JavaObj) else None
                packs.append((str(name or ""), pack_files(item)))
    return packs  # type: ignore[return-value]


def _decode_stream(fmt: str, src_path, out_path, limit: int) -> int:
    """Decode a whole-pack deflate or bzip2 stream to ``out_path``, at most ``limit`` bytes."""
    dec = zlib.decompressobj() if fmt == "deflate" else bz2.BZ2Decompressor()
    total = 0
    with open(src_path, "rb") as src, open(out_path, "wb") as out:
        while True:
            chunk = src.read(1 << 20)
            if not chunk or dec.eof:
                break
            while True:
                piece = dec.decompress(chunk, 1 << 20)
                total += len(piece)
                if total > limit:
                    raise ValueError("pack exceeds the output budget")
                out.write(piece)
                if dec.eof:
                    break
                if fmt == "deflate":
                    chunk = dec.unconsumed_tail
                    if not chunk:
                        break
                else:
                    chunk = b""
                    if dec.needs_input:
                        break
    return total


def _is_izpack_zip(f, offset: int, size: int) -> bool:
    tail_at = max(offset, size - (65535 + 22))
    tail = read_at(f, tail_at, size - tail_at)
    i = tail.rfind(b"PK\x05\x06")
    if i < 0 or len(tail) - i < 22:
        return False
    cdsize, cdoff = struct.unpack_from("<II", tail, i + 12)
    if cdsize > 32 << 20 or cdsize == 0:
        return False
    at = tail_at + i
    cd = read_at(f, at - cdsize, cdsize) if at - cdsize >= offset else b""
    return b"resources/packs.info" in cd and b"com/izforge/izpack/" in cd


class IzPack(Handler):
    name = "izpack"
    magics = [(0, b"PK\x03\x04")]
    is_filesystem = True
    priority = 61

    def probe(self, f, offset, size):
        return self.match(offset, None) if _is_izpack_zip(f, offset, size) else None

    def extract(self, src, offset, length, ctx, m):
        Zip().extract(src, offset, length, ctx, m)
        ctx.meta["installer_format"] = "izpack"
        info_e = ctx.entries.get("resources/info")
        packs_e = ctx.entries.get("resources/packs.info")
        man = ctx.entries.get("META-INF/MANIFEST.MF")
        if man is not None and man.sha256:
            text = ctx.store.path(man.sha256).read_bytes()[:8192].decode("utf-8", "replace")
            mm = re.search(r"Created-By:\s*([0-9][\w.\-]*)\s*\(IzPack\)", text)
            if mm:
                ctx.meta["izpack_version"] = mm.group(1)
        info: dict[str, str] = {}
        if info_e is not None and info_e.sha256:
            info = read_info(ctx.store.path(info_e.sha256).read_bytes())
            if info.get("appName"):
                ctx.meta["installer_name"] = info["appName"][:300]
            if info.get("appVersion"):
                ctx.meta["installer_version"] = info["appVersion"][:100]
            if info.get("compressionFormat"):
                ctx.meta["izpack_compression"] = info["compressionFormat"]
        if packs_e is None or not packs_e.sha256:
            return
        try:
            packs = read_pack_files(ctx.store.path(packs_e.sha256).read_bytes())
        except (JavaSerError, struct.error, IndexError, RecursionError) as e:
            ctx.warn(f"IzPack packs.info not decoded ({e}): packs stay as stream files")
            ctx.add_other("izpack/packs-unread", "izpack-packs-unread")
            return
        ctx.meta["izpack_packs"] = len(packs)
        fmt = (info.get("compressionFormat") or "").lower()
        for pname, files in packs:
            ctx.check()
            rel = f"resources/packs/pack-{pname}"
            ent = ctx.entries.get(rel)
            if ent is None or not ent.sha256:
                ctx.warn(f"IzPack pack {pname!r}: stream member {rel} not found")
                continue
            if self._expand(ctx, ent, pname, files, fmt):
                ctx.entries.pop(rel, None)
                if rel in ctx.order:
                    ctx.order.remove(rel)

    def _expand(self, ctx, ent, pname: str, files: list[dict], fmt: str) -> bool:
        path = ctx.store.path(ent.sha256)
        stream_path = path
        if fmt not in ("", "default", "none"):
            if fmt not in ("deflate", "bzip2", "bz2"):
                ctx.warn(f"IzPack pack {pname!r}: compression {fmt!r} not supported, stream kept")
                ctx.add_other(f"izpack/{pname}/_unread", "izpack-pack-compression-unsupported")
                return False
            tmp = ctx.tempdir() / "pack.bin"
            try:
                _decode_stream(fmt, path, tmp, ctx.budget.file_room()[0])
            except (zlib.error, OSError, EOFError, ValueError) as e:
                ctx.warn(f"IzPack pack {pname!r}: {e}")
                ctx.add_other(f"izpack/{pname}/_unread", "izpack-pack-undecodable")
                return False
            stream_path = tmp
        done = 0
        with open(stream_path, "rb") as f:
            for pf in files:
                ctx.check()
                target = re.sub(r"^\$\{?[A-Za-z_]+\}?[\\/]?", "", str(pf["target"]).replace("\\", "/"))
                rel = f"izpack/{pname}/{target}"
                if pf["is_dir"]:
                    ctx.add_dir(rel)
                    continue
                if pf["linked"] or not target:
                    continue
                n = _signed(pf["size"], 64)
                if pf["pack200"]:
                    ctx.warn(f"{rel}: pack200-compressed jar not decoded")
                    ctx.add_other(rel, "izpack-pack200")
                    continue
                off = _signed(pf["offset"], 64)
                if n < 0 or off < 0:
                    ctx.add_other(rel, "izpack-bad-entry")
                    continue
                f.seek(off)
                ctx.add_file(rel, f, length=n)
                done += 1
        ctx.meta["izpack_files"] = ctx.meta.get("izpack_files", 0) + done
        return True


HANDLERS = [IzPack]
