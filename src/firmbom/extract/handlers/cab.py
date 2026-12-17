"""Microsoft Cabinet (.cab): Windows CE/Embedded installers and OS packages, Windows driver and update packages.

Layout (MS-CAB): CFHEADER ("MSCF", cabinet size, offset of the first CFFILE, version 1.3, folder and file
counts, flags, optional reserve sizes and previous/next cabinet names), then CFFOLDER records (offset of the
folder's first CFDATA block, block count, compression type), CFFILE records (uncompressed size, offset in
the folder's uncompressed stream, folder index, DOS date/time, attributes, NUL-terminated name), and the
CFDATA blocks (checksum, compressed and uncompressed sizes, data).

Compression per folder: none, or MSZIP ("CK" + a raw deflate block, each block's window continuing from
the previous one). Quantum and LZX folders are listed but not decompressed.
"""

from __future__ import annotations

import struct
import zlib

from ..base import Handler, NotThisFormat, read_at

MAX_FILES = 65535
MAX_BLOCK = 32768 + 6144  # MSZIP: at most 32 KiB uncompressed, a little more compressed
_KIND = {0: "none", 1: "mszip", 2: "quantum", 3: "lzx"}


def _cstr(f, pos: int, limit: int = 1024) -> tuple[bytes, int]:
    raw = read_at(f, pos, limit)
    end = raw.find(b"\x00")
    if end < 0:
        raise NotThisFormat("unterminated name")
    return raw[:end], pos + end + 1


def parse_header(f, offset: int, size: int) -> dict:
    hdr = read_at(f, offset, 36)
    if len(hdr) < 36 or hdr[:4] != b"MSCF":
        raise NotThisFormat("no MSCF signature")
    cb_cab, coff_files = struct.unpack_from("<I4xI", hdr, 8)
    minor, major, nfolders, nfiles, flags = struct.unpack_from("<BBHHH", hdr, 24)
    if major != 1 or minor != 3 or not 0 < nfolders <= nfiles or not 0 < nfiles <= MAX_FILES or flags & ~7:
        raise NotThisFormat("implausible CFHEADER")
    if not 36 < coff_files < cb_cab or cb_cab > size - offset:
        raise NotThisFormat("CFHEADER offsets out of range")
    pos = offset + 36
    res_folder = res_data = 0
    if flags & 4:
        cb_hdr, res_folder, res_data = struct.unpack("<HBB", read_at(f, pos, 4))
        pos += 4 + cb_hdr
    for bit in (1, 2):  # previous / next cabinet: file name and disk name
        if flags & bit:
            _, pos = _cstr(f, pos)
            _, pos = _cstr(f, pos)
    folders = []
    for _ in range(nfolders):
        rec = read_at(f, pos, 8)
        if len(rec) < 8:
            raise NotThisFormat("truncated CFFOLDER")
        start, nblocks, comp = struct.unpack("<IHH", rec)
        if start >= cb_cab:
            raise NotThisFormat("CFFOLDER data offset out of range")
        folders.append({"start": offset + start, "blocks": nblocks, "kind": _KIND.get(comp & 0xF, "unknown"),
                        "window_bits": (comp >> 8) & 0x1F})
        pos += 8 + res_folder
    files = []
    pos = offset + coff_files
    for _ in range(nfiles):
        rec = read_at(f, pos, 16)
        if len(rec) < 16:
            raise NotThisFormat("truncated CFFILE")
        cb, off, ifolder, _date, _time, attrs = struct.unpack("<IIHHHH", rec)
        name, pos = _cstr(f, pos + 16)
        files.append({"size": cb, "offset": off, "folder": ifolder, "attrs": attrs,
                      "name": name.decode("utf-8" if attrs & 0x80 else "cp1252", "replace")})
    return {"size": cb_cab, "folders": folders, "files": files, "res_data": res_data, "flags": flags}


def folder_stream(f, folder: dict, res_data: int, end: int, limit: int):
    """Yield the uncompressed bytes of a folder, block by block."""
    pos = folder["start"]
    history = b""
    total = 0
    for _ in range(folder["blocks"]):
        hdr = read_at(f, pos, 8)
        if len(hdr) < 8:
            raise ValueError("truncated CFDATA")
        _csum, cb, cbu = struct.unpack("<IHH", hdr)
        pos += 8 + res_data
        if pos + cb > end or cb > MAX_BLOCK:
            raise ValueError("CFDATA block out of range")
        data = read_at(f, pos, cb)
        pos += cb
        if folder["kind"] == "none":
            out = data
        else:  # mszip
            if data[:2] != b"CK":
                raise ValueError("MSZIP block without CK signature")
            d = zlib.decompressobj(-15, zdict=history) if history else zlib.decompressobj(-15)
            out = d.decompress(data[2:], cbu or 32768)
            history = (history + out)[-32768:]
        total += len(out)
        if total > limit:
            raise ValueError("folder exceeds the output budget")
        yield out


class Cab(Handler):
    name = "cab"
    magics = [(0, b"MSCF\x00\x00\x00\x00")]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        try:
            h = parse_header(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        return self.match(offset, h["size"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            h = parse_header(f, offset, size)
            end = offset + h["size"]
            ctx.meta["cab_folders"] = [x["kind"] for x in h["folders"]][:64]
            by_folder: dict[int, list[dict]] = {}
            for fi in h["files"]:
                by_folder.setdefault(fi["folder"], []).append(fi)
            for idx, folder in enumerate(h["folders"]):
                members = sorted(by_folder.get(idx, []), key=lambda x: x["offset"])
                if not members:
                    continue
                if folder["kind"] == "lzx":
                    self._lzx_folder(f, idx, folder, members, h["res_data"], end, ctx)
                    continue
                if folder["kind"] == "quantum":
                    self._quantum_folder(f, idx, folder, members, h["res_data"], end, ctx)
                    continue
                if folder["kind"] not in ("none", "mszip"):
                    ctx.warn(f"folder {idx}: {folder['kind']} compression not supported")
                    for fi in members:
                        ctx.add_other(fi["name"].replace("\\", "/"), f"cab-{folder['kind']}")
                    continue
                need = max(fi["offset"] + fi["size"] for fi in members)
                buf = bytearray()
                try:
                    for chunk in folder_stream(f, folder, h["res_data"], end, min(need, ctx.budget_bytes)):
                        ctx.check()
                        buf += chunk
                        if len(buf) >= need:
                            break
                except (ValueError, zlib.error) as e:
                    ctx.warn(f"folder {idx}: {e}")
                for fi in members:
                    if fi["offset"] + fi["size"] <= len(buf):
                        ctx.add_file(fi["name"].replace("\\", "/"), bytes(buf[fi["offset"]:fi["offset"] + fi["size"]]))
                    else:
                        ctx.add_other(fi["name"].replace("\\", "/"), "truncated")
            ctx.consumed = h["size"]
        for fi in h["files"]:
            if fi["folder"] >= 0xFFFD:  # continued from/to another cabinet of a set
                ctx.warn("file spans cabinets of a set: " + fi["name"][:80])


    @staticmethod
    def _lzx_folder(f, idx: int, folder: dict, members: list[dict], res_data: int, end: int, ctx) -> None:
        from ..lzx import LzxError, decompress

        need = max(fi["offset"] + fi["size"] for fi in members)
        if need > ctx.budget_bytes - ctx.bytes_written:
            ctx.warn(f"folder {idx}: {need} bytes exceed the output budget")
            return
        pos, payload = folder["start"], bytearray()
        try:
            for _ in range(folder["blocks"]):
                hdr = read_at(f, pos, 8)
                if len(hdr) < 8:
                    raise LzxError("truncated CFDATA")
                _csum, cb, _cbu = struct.unpack("<IHH", hdr)
                pos += 8 + res_data
                if pos + cb > end:
                    raise LzxError("CFDATA block out of range")
                payload += read_at(f, pos, cb)
                pos += cb
            buf = decompress(bytes(payload), folder["window_bits"], need)
        except (LzxError, IndexError, struct.error) as e:
            ctx.warn(f"folder {idx}: LZX: {e}")
            for fi in members:
                ctx.add_other(fi["name"].replace("\\", "/"), "cab-lzx-damaged")
            return
        for fi in members:
            ctx.add_file(fi["name"].replace("\\", "/"), buf[fi["offset"]:fi["offset"] + fi["size"]])

    @staticmethod
    def _quantum_folder(f, idx: int, folder: dict, members: list[dict], res_data: int, end: int, ctx) -> None:
        """A Quantum folder (the CFDATA blocks are one stream with a model that runs across them)."""
        from ..codecs import quantum
        from ..codecs import CodecError

        need = max(fi["offset"] + fi["size"] for fi in members)
        if need > ctx.budget_bytes - ctx.bytes_written:
            ctx.warn(f"folder {idx}: {need} bytes exceed the output budget")
            return
        pos, blocks = folder["start"], []
        try:
            for _ in range(folder["blocks"]):
                hdr = read_at(f, pos, 8)
                if len(hdr) < 8:
                    raise ValueError("truncated CFDATA")
                _csum, cb, _cbu = struct.unpack("<IHH", hdr)
                pos += 8 + res_data
                if pos + cb > end or cb > MAX_BLOCK:
                    raise ValueError("CFDATA block out of range")
                blocks.append(read_at(f, pos, cb))
                pos += cb
            buf = quantum.decompress_folder(blocks, folder["window_bits"], need)
        except (CodecError, ValueError, IndexError, struct.error) as e:
            ctx.warn(f"folder {idx}: Quantum: {e}")
            for fi in members:
                ctx.add_other(fi["name"].replace("\\", "/"), "cab-quantum-damaged")
            return
        for fi in members:
            ctx.add_file(fi["name"].replace("\\", "/"), buf[fi["offset"]:fi["offset"] + fi["size"]])


HANDLERS = [Cab]
