"""DJI firmware containers: the ``xV4`` package and the ``IM*H`` signed module.

Layouts come from the public dji-firmware-tools sources (``dji_xv4_fwcon.py``, ``dji_imah_fwsig.py``), little endian.

``xV4`` package: 64-byte header {u32 magic 0x12345678, u16 magic_ver, u16 header end offset, u32 timestamp,
manufacturer[16], model[16], u16 entry count, u32 latest version, u32 rollback version (both XOR-obfuscated with
the timestamp and 0x5127A564), 10 pad}, then entries of 52 bytes {u8 target (low 5 bits module kind, high 3 model),
u8 spcoding (high nibble encryption type), u16, u32 version, u32 data offset (absolute), u32 stored length,
u32 plain length, md5 of stored data, md5 of plain data}, then a u16 checksum; header end offset = 64 + 52 n + 2.
Each module is emitted as ``module-<kind>-<n>.bin`` and its MD5 is checked. A module with an encryption type is
AES-128 encrypted with a key that is not part of the file: it is emitted as stored and marked ``encrypted``.

``IM*H`` module: 192-byte header {magic, u32 header version (0 2016, 1 2017, 2 2018), u32 size, 4 reserved,
u32 header size (192 + 32 chunks), u32 signature size (256/384), u32 payload size, u32 total size, os, arch,
compression, anti-version, u32 auth algorithm, auth key id[4], encryption key id[4], scramble key[16],
name[32], type[4], u32 version, u32 date, ..., u32 chunk count at 156, SHA-256 of the payload at 160}, then 32-byte
chunk headers {id[4], u32 offset (from the end of header + signature), u32 size, u32 attributes (bit 0: not
encrypted), u64 address, 8 reserved}, the RSA signature and the payload. Each chunk is emitted as ``<id>.bin``;
chunks that are not flagged as plain are AES encrypted and are marked ``encrypted`` (reported, not decoded: the keys
are not in the file).
"""

from __future__ import annotations

import hashlib
import re
import struct

from ..base import Handler, NotThisFormat, read_at

XV4_MAGIC = 0x12345678
XV4_HDR, XV4_ENTRY = 64, 52
IMAH_HDR, IMAH_CHUNK = 192, 32
MAX_ENTRIES = 256
MAX_CHUNKS = 64
MD5_LIMIT = 1 << 30
_SAFE = re.compile(r"[^A-Za-z0-9._-]")


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("ascii", "replace").strip()


def _ver(v: int) -> str:
    return f"{v >> 24 & 0xFF}.{v >> 16 & 0xFF}.{v & 0xFFFF}"


# ------------------------------------------------------------------ xV4
def _xv4(f, offset: int, avail: int):
    h = read_at(f, offset, XV4_HDR)
    if len(h) < XV4_HDR:
        raise NotThisFormat("xv4 header")
    magic, mver, hend, ts = struct.unpack_from("<IHHI", h, 0)
    n = struct.unpack_from("<H", h, 44)[0]
    if magic != XV4_MAGIC or not 0 < n <= MAX_ENTRIES or hend != XV4_HDR + XV4_ENTRY * n + 2 or hend > avail:
        raise NotThisFormat("xv4 header fields")
    tbl = read_at(f, offset + XV4_HDR, XV4_ENTRY * n)
    ents = []
    for i in range(n):
        e = tbl[i * XV4_ENTRY:(i + 1) * XV4_ENTRY]
        target, spc, _r, ver, off, stored, plain = struct.unpack_from("<BBHIIII", e, 0)
        if stored and (off < hend or off + stored > avail):
            raise NotThisFormat("xv4 module outside the package")
        ents.append(dict(target=target, spc=spc, version=ver, off=off, stored=stored, plain=plain,
                         md5=e[20:36], plain_md5=e[36:52]))
    end = max([hend] + [e["off"] + e["stored"] for e in ents])
    return h, mver, ts, ents, end


class DjiXv4(Handler):
    name = "dji-xv4"
    magics = [(0, struct.pack("<I", XV4_MAGIC))]
    is_filesystem = False
    priority = 60

    def probe(self, f, offset, size):
        try:
            h, mver, ts, ents, end = _xv4(f, offset, size - offset)
        except NotThisFormat:
            return None
        return self.match(offset, end, model=_cstr(h[28:44]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            h, mver, ts, ents, end = _xv4(f, offset, length if length is not None else src.stat().st_size - offset)
            ctx.meta.update({"vendor": "DJI", "format": "dji-xv4", "manufacturer": _cstr(h[12:28]),
                             "model": _cstr(h[28:44]), "timestamp": ts, "modules": len(ents)})
            latest = struct.unpack_from("<I", h, 46)[0] ^ 0x5127A564 ^ ts
            ctx.meta["firmware_version"] = _ver(latest & 0xFFFFFFFF)
            for i, e in enumerate(ents):
                if not e["stored"]:
                    continue
                kind, model = e["target"] & 0x1F, e["target"] >> 5
                enc = e["spc"] >> 4
                name = f"module-{kind:02d}-{i}.bin"
                meta = {"module_kind": kind, "module_model": model, "module_version": _ver(e["version"])}
                if e["stored"] <= MD5_LIMIT:
                    md5 = hashlib.md5()
                    f.seek(offset + e["off"])
                    left = e["stored"]
                    while left:
                        b = f.read(min(left, 1 << 20))
                        if not b:
                            break
                        md5.update(b)
                        left -= len(b)
                    meta["md5_ok"] = md5.digest() == e["md5"]
                    if not meta["md5_ok"]:
                        ctx.warn(f"DJI module {i} MD5 mismatch")
                if enc:
                    meta.update({"encrypted": True, "encryption": f"aes-128-cbc (type {enc})"})
                    ctx.warn(f"DJI module {i} is encrypted (type {enc}); stored bytes emitted, not decoded")
                f.seek(offset + e["off"])
                ctx.add_file(name, f, length=e["stored"], meta=meta)


# ------------------------------------------------------------------ IM*H
def _imah(f, offset: int, avail: int):
    h = read_at(f, offset, IMAH_HDR)
    if len(h) < IMAH_HDR or h[:4] != b"IM*H":
        raise NotThisFormat("imah magic")
    ver, size = struct.unpack_from("<II", h, 4)
    hsz, ssz, psz, total = struct.unpack_from("<4I", h, 16)
    nch = struct.unpack_from("<I", h, 156)[0]
    if ver > 4 or not 0 < nch <= MAX_CHUNKS or hsz != IMAH_HDR + IMAH_CHUNK * nch or ssz > 4096:
        raise NotThisFormat("imah header fields")
    if total != hsz + ssz + psz or total > avail:
        raise NotThisFormat("imah sizes")
    ch = read_at(f, offset + IMAH_HDR, IMAH_CHUNK * nch)
    chunks = []
    for i in range(nch):
        cid, coff, csz, attr, addr = struct.unpack_from("<4sIIIQ", ch, i * IMAH_CHUNK)
        if coff + csz > psz:
            raise NotThisFormat("imah chunk outside the payload")
        chunks.append((cid, coff, csz, attr, addr))
    return h, chunks, total


class DjiImah(Handler):
    name = "dji-imah"
    magics = [(0, b"IM*H")]
    is_filesystem = False
    priority = 60

    def probe(self, f, offset, size):
        try:
            h, chunks, total = _imah(f, offset, size - offset)
        except NotThisFormat:
            return None
        return self.match(offset, total, module=_cstr(h[64:96]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            h, chunks, total = _imah(f, offset, length if length is not None else src.stat().st_size - offset)
            hsz, ssz = struct.unpack_from("<2I", h, 16)
            hv = struct.unpack_from("<I", h, 100)[0]
            ctx.meta.update({"vendor": "DJI", "format": "dji-imah", "module_name": _cstr(h[64:96]),
                             "module_type": _cstr(h[96:100]), "version": _ver(hv),
                             "date": f"{struct.unpack_from('<I', h, 104)[0]:08x}",
                             "header_version": struct.unpack_from("<I", h, 4)[0],
                             "auth_key": _cstr(h[40:44]), "enc_key": _cstr(h[44:48]),
                             "signature_bytes": ssz, "chunks": len(chunks)})
            base = offset + hsz + ssz
            for i, (cid, coff, csz, attr, addr) in enumerate(chunks):
                if not csz:
                    continue
                name = _SAFE.sub("_", _cstr(cid)) or f"chunk{i}"
                plain = bool(attr & 1)
                meta = {"load_address": hex(addr), "encrypted": not plain}
                if not plain:
                    ctx.warn(f"DJI chunk {name} is encrypted (AES, key not in the image); emitted as stored")
                f.seek(base + coff)
                ctx.add_file(f"{i}-{name}.bin", f, length=csz, meta=meta)


HANDLERS = [DjiXv4, DjiImah]
