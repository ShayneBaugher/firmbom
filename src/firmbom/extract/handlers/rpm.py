"""RPM package files (``.rpm``) shipped inside an image: update repositories, SDK payloads, staged installs.

Layout: a 96-byte lead (magic ED AB EE DB), the signature header, padded to 8 bytes, the main header, then the
payload (a cpio archive, compressed with the header's PAYLOADCOMPRESSOR). Both headers are
{8E AD E8 01, 4 reserved bytes, u32 BE index count, u32 BE store size, 16-byte index entries {tag, type,
offset, count}, store}. The package identity (name, epoch, version, release, arch, license, vendor, source
rpm) becomes container metadata; the payload is emitted as one file that the engine decompresses and unpacks.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

LEAD_MAGIC = b"\xed\xab\xee\xdb"
HDR_MAGIC = b"\x8e\xad\xe8\x01"
MAX_INDEX = 1 << 16
MAX_STORE = 256 << 20
TAGS = {1000: "name", 1001: "version", 1002: "release", 1003: "epoch", 1004: "summary", 1010: "distribution",
        1011: "vendor", 1014: "license", 1015: "packager", 1020: "url", 1021: "os", 1022: "arch",
        1044: "sourcerpm", 1124: "payloadformat", 1125: "payloadcompressor"}
EXT = {"gzip": ".gz", "xz": ".xz", "lzma": ".lzma", "bzip2": ".bz2", "zstd": ".zst"}
T_INT32, T_STRING, T_STRING_ARRAY, T_I18N = 4, 6, 8, 9


def _header(f, pos: int, end: int) -> tuple[int, int, bytes, bytes] | None:
    """(index count, store size, index bytes, store bytes) of the header structure at pos."""
    head = read_at(f, pos, 16)
    if len(head) < 16 or head[:4] != HDR_MAGIC:
        return None
    nindex, hsize = struct.unpack(">II", head[8:16])
    if not 0 < nindex <= MAX_INDEX or hsize > MAX_STORE or pos + 16 + 16 * nindex + hsize > end:
        return None
    index = read_at(f, pos + 16, 16 * nindex)
    store = read_at(f, pos + 16 + 16 * nindex, hsize)
    return nindex, hsize, index, store


def header_tags(index: bytes, store: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    for i in range(0, len(index), 16):
        tag, typ, off, count = struct.unpack_from(">IIII", index, i)
        key = TAGS.get(tag)
        if key is None or off >= len(store):
            continue
        if typ == T_INT32 and count >= 1 and off + 4 <= len(store):
            out[key] = str(struct.unpack_from(">I", store, off)[0])
        elif typ in (T_STRING, T_STRING_ARRAY, T_I18N):
            nul = store.find(b"\x00", off)
            raw = store[off:nul if nul >= 0 else len(store)]
            out[key] = raw[:1024].decode("utf-8", "replace")
    return out


def parse(f, offset: int, end: int) -> tuple[dict[str, str], int] | None:
    """(header tags, payload offset) of the RPM at offset."""
    lead = read_at(f, offset, 96)
    if len(lead) < 96 or lead[:4] != LEAD_MAGIC or lead[4] not in (3, 4):
        return None
    sig = _header(f, offset + 96, end)
    if sig is None:
        return None
    pos = offset + 96 + 16 + 16 * sig[0] + sig[1]
    pos += (-pos) % 8
    main = _header(f, pos, end)
    if main is None:
        return None
    tags = header_tags(main[2], main[3])
    if not tags.get("name"):
        return None
    tags["type"] = "source" if struct.unpack_from(">H", lead, 6)[0] == 1 else "binary"
    return tags, pos + 16 + 16 * main[0] + main[1]


class Rpm(Handler):
    name = "rpm"
    magics = [(0, LEAD_MAGIC)]
    priority = 60
    carvable = False

    def probe(self, f, offset, size):
        p = parse(f, offset, size)
        if p is None:
            return None
        return self.match(offset, size - offset, package=p[0].get("name"))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = offset + length if length is not None else f.seek(0, 2)
            p = parse(f, offset, end)
            if p is None:
                raise NotThisFormat("RPM package")
            tags, payload = p
            ctx.meta.update({"rpm_" + k: v for k, v in tags.items()
                             if k not in ("payloadformat", "payloadcompressor") and v})
            if payload < end:
                fmt = tags.get("payloadformat") or "cpio"
                f.seek(payload)
                ctx.add_file(f"payload.{fmt}{EXT.get(tags.get('payloadcompressor', ''), '')}", f, length=end - payload)


HANDLERS = [Rpm]
