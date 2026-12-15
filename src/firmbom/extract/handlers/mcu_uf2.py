"""UF2 firmware files (Microsoft's USB Flashing Format, https://github.com/microsoft/uf2, README "UF2 file format").

A UF2 file is a run of 512-byte blocks, little endian: ``magicStart0`` 0x0A324655 ("UF2\\n"), ``magicStart1`` 0x9E5D5157,
``flags``, ``targetAddr``, ``payloadSize`` (at most 476), ``blockNo``, ``numBlocks``, ``fileSize`` or family id, 476 data
bytes and ``magicEnd`` 0x0AB16F30. Flags: 0x1 not main flash, 0x1000 file container, 0x2000 family id present, 0x4000
MD5 checksum region in the last 24 bytes of the data, 0x8000 extension tags after the payload.

Blocks of different families may be concatenated in one file, so each family is rebuilt on its own into an address-mapped
image named ``<family>@0x<first address>.bin`` (gaps filled with 0xFF when the image is not mostly empty, else one file
per contiguous run). A block repeated for the same address must carry the same bytes (the format allows the OS to write
a block twice): a conflict is reported and the later block wins. Blocks flagged "not main flash" are not part of the
image; they are written under ``not-main-flash/``. File-container blocks rebuild their files (the name sits after the
payload) under ``files/``. MD5 region checksums are verified against the rebuilt image; extension tags (version,
device description, page size, SHA-2) are recorded as metadata.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import BinaryIO

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at

BLOCK = 512
MAGIC0, MAGIC1, MAGIC_END = 0x0A324655, 0x9E5D5157, 0x0AB16F30
F_NOT_MAIN, F_FILE, F_FAMILY, F_MD5, F_TAGS = 0x1, 0x1000, 0x2000, 0x4000, 0x8000
KNOWN_FLAGS = F_NOT_MAIN | F_FILE | F_FAMILY | F_MD5 | F_TAGS
MAX_IMAGE_SPAN = 32 << 20
MAX_FILE_SIZE = 1 << 30
# family ids of the project's uf2families.json that firmware images are commonly labelled with
FAMILIES = {
    0x16573617: "ATMEGA32", 0x1851780A: "SAML21", 0x1B57745F: "NRF52", 0x1C5F21B0: "ESP32", 0x1E1F432D: "STM32L1",
    0x202E3A91: "STM32L0", 0x21460FF0: "STM32WL", 0x22E0D6FC: "RTL8710B", 0x2ABC77EC: "LPC55", 0x300F5633: "STM32G0",
    0x04240BDF: "STM32L5", 0x4C71240A: "STM32G4", 0x4FB2D5BD: "MIMXRT10XX", 0x53B80F00: "STM32F7", 0x55114460: "SAMD51",
    0x57755A57: "STM32F4", 0x5A18069B: "FX2", 0x5D1A0A2E: "STM32F2", 0x5EE21072: "STM32F1", 0x621E937A: "NRF52833",
    0x647824B6: "STM32F0", 0x68ED2B88: "SAMD21", 0x6B846188: "STM32F3", 0x6DB66082: "STM32H7", 0x70D16653: "STM32WB",
    0x7EAB61ED: "ESP8266", 0xADA52840: "NRF52840", 0xBFDD4EEE: "ESP32S2", 0xC47E5767: "ESP32S3", 0xD42BA06C: "ESP32C3",
    0x2B88D29C: "ESP32C2", 0x540DDF62: "ESP32C6", 0x332726F6: "ESP32H2", 0xE48BFF56: "RP2040", 0xE48BFF57: "RP2XXX_ABSOLUTE",
    0xE48BFF58: "RP2XXX_DATA", 0xE48BFF59: "RP2350_ARM_S", 0xE48BFF5A: "RP2350_RISCV", 0xE48BFF5B: "RP2350_ARM_NS",
}
TAGS = {0x9FC7BC: "version", 0x650D9D: "device", 0x0BE9F7: "page_size", 0xB46DB0: "sha2", 0xC8A729: "device_type"}


def parse_block(raw: bytes) -> dict | None:
    """The fields of a block, or None when it is not a valid UF2 block."""
    if len(raw) != BLOCK:
        return None
    m0, m1, flags, addr, size, no, total, fam = struct.unpack_from("<8I", raw, 0)
    if m0 != MAGIC0 or m1 != MAGIC1 or struct.unpack_from("<I", raw, BLOCK - 4)[0] != MAGIC_END:
        return None
    if size > 476 or flags & ~KNOWN_FLAGS or not total:
        return None
    return {"flags": flags, "addr": addr, "size": size, "no": no, "total": total, "fam": fam, "raw": raw}


def count_blocks(f: BinaryIO, offset: int, size: int) -> int:
    """How many consecutive valid blocks start at ``offset``."""
    n = 0
    pos = offset
    while pos + BLOCK <= size:
        buf = read_at(f, pos, min(1 << 20, (size - pos) // BLOCK * BLOCK))
        for i in range(0, len(buf) - BLOCK + 1, BLOCK):
            if parse_block(buf[i:i + BLOCK]) is None:
                return n
            n += 1
        pos += len(buf)
        if not buf:
            break
    return n


def _tags(b: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    pos = 32 + b["size"]
    pos = (pos + 3) & ~3
    raw = b["raw"]
    while pos + 4 <= BLOCK - 4:
        n = raw[pos]
        typ = raw[pos + 1] | raw[pos + 2] << 8 | raw[pos + 3] << 16
        if n == 0 or n < 4 or pos + n > BLOCK - 4:
            break
        body = raw[pos + 4:pos + n]
        name = TAGS.get(typ, f"tag_{typ:06x}")
        if name in ("version", "device"):
            out[name] = body.decode("utf-8", "replace")
        elif name in ("page_size", "device_type") and len(body) in (4, 8):
            out[name] = str(int.from_bytes(body, "little"))
        else:
            out[name] = body.hex()
        pos = (pos + n + 3) & ~3
    return out


class Uf2(Handler):
    name = "uf2"
    fmt = "uf2"
    magics = [(0, struct.pack("<II", MAGIC0, MAGIC1))]
    priority = 60

    def probe(self, f, offset, size):
        if size - offset < BLOCK or parse_block(read_at(f, offset, BLOCK)) is None:
            return None
        n = count_blocks(f, offset, size)
        return self.match(offset, n * BLOCK, blocks=n)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            n = count_blocks(f, offset, end)
            if not n:
                raise NotThisFormat("no UF2 block")
            ctx.consumed = n * BLOCK
            images: dict[int | None, dict[int, bytes]] = {}
            files: dict[str, dict[int, bytes]] = {}
            sizes: dict[str, int] = {}
            skipped: list[tuple[int, bytes]] = []
            regions: dict[int | None, set[tuple[int, int, bytes]]] = {}
            tags: dict[str, str] = {}
            seen_no: set[int] = set()
            totals: set[int] = set()
            pos = offset
            for _ in range(n):
                ctx.check()
                b = parse_block(read_at(f, pos, BLOCK))
                pos += BLOCK
                if b is None:
                    break
                seen_no.add(b["no"])
                totals.add(b["total"])
                raw, size, flags = b["raw"], b["size"], b["flags"]
                payload = raw[32:32 + size]
                if flags & F_TAGS:
                    tags.update(_tags(b))
                if flags & F_FILE:
                    end_name = raw.find(b"\0", 32 + size, BLOCK - 4)
                    name = raw[32 + size:end_name if end_name >= 0 else BLOCK - 5].decode("utf-8", "surrogateescape")
                    if not name or b["fam"] > MAX_FILE_SIZE:
                        ctx.warn("UF2 file-container block without a usable name or size")
                        continue
                    files.setdefault(name, {})[b["addr"]] = payload
                    sizes[name] = b["fam"]
                    continue
                if flags & F_NOT_MAIN:
                    skipped.append((b["addr"], payload))
                    continue
                fam = b["fam"] if flags & F_FAMILY else None
                segs = images.setdefault(fam, {})
                old = segs.get(b["addr"])
                if old is not None and old != payload:
                    ctx.warn(f"UF2 block for {b['addr']:#x} written twice with different bytes; the later one is used")
                segs[b["addr"]] = payload
                if flags & F_MD5 and size <= 476 - 24:
                    st, ln = struct.unpack_from("<II", raw, 32 + 476 - 24)
                    regions.setdefault(fam, set()).add((st, ln, raw[32 + 476 - 16:32 + 476]))
            if len(totals) > 1:
                ctx.meta["uf2_files_concatenated"] = len(totals)
            elif totals and max(totals) != len(seen_no):
                ctx.warn(f"UF2 file declares {max(totals)} blocks but {len(seen_no)} distinct block numbers are present")
            if tags:
                ctx.meta["uf2_tags"] = tags
            for fam in sorted(images, key=lambda k: -1 if k is None else k):
                self._image(ctx, fam, images[fam], regions.get(fam, set()))
            for name in sorted(files):
                self._container_file(ctx, name, files[name], sizes[name])
            for addr, payload in skipped[:64]:
                ctx.add_file(f"not-main-flash/{addr:08x}.bin", payload)

    @staticmethod
    def _image(ctx: ExtractContext, fam: int | None, segs: dict[int, bytes], regions: set) -> None:
        label = "nofamily" if fam is None else f"{FAMILIES.get(fam, 'family')}-{fam:08x}"
        runs: list[list] = []  # [start, bytearray]
        for addr in sorted(segs):
            data = segs[addr]
            if runs and runs[-1][0] + len(runs[-1][1]) == addr:
                runs[-1][1] += data
            elif runs and addr < runs[-1][0] + len(runs[-1][1]):
                cur = runs[-1]
                cut = addr - cur[0]
                cur[1][cut:cut + len(data)] = data  # overlapping blocks: later address wins
            else:
                runs.append([addr, bytearray(data)])
        lo = runs[0][0]
        hi = runs[-1][0] + len(runs[-1][1])
        have = sum(len(r[1]) for r in runs)
        flat: bytes | None = None
        if len(runs) == 1:
            flat = bytes(runs[0][1])
        elif hi - lo <= MAX_IMAGE_SPAN and hi - lo - have <= 8 * have + (1 << 20):
            buf = bytearray(b"\xff") * (hi - lo)
            for st, data in runs:
                buf[st - lo:st - lo + len(data)] = data
            flat = bytes(buf)
        if flat is not None:
            ctx.add_file(f"{label}@{lo:#010x}.bin", flat, meta={"address": lo, "family": fam})
        else:
            for st, data in runs:
                ctx.add_file(f"{label}@{st:#010x}.bin", bytes(data), meta={"address": st, "family": fam})
            ctx.warn(f"UF2 family {label}: sparse image written as {len(runs)} runs")
        ok = bad = 0
        for st, ln, md5 in sorted(regions):
            blob = bytearray()
            for rs, data in runs:
                if rs <= st < rs + len(data):
                    blob = data[st - rs:st - rs + ln]
                    break
            if len(blob) != ln:
                continue
            if hashlib.md5(bytes(blob)).digest() == md5:
                ok += 1
            else:
                bad += 1
                ctx.warn(f"UF2 family {label}: MD5 of region {st:#x}+{ln:#x} does not match the data")
        if ok or bad:
            ctx.meta.setdefault("uf2_md5_regions", {})[label] = {"ok": ok, "bad": bad}

    @staticmethod
    def _container_file(ctx: ExtractContext, name: str, parts: dict[int, bytes], size: int) -> None:
        present = sum(len(d) for d in parts.values())
        if size > present * 64 + (1 << 20):  # a size field far beyond the data present: do not allocate for it
            ctx.warn(f"UF2 container file {name}: declared size {size} is far larger than the {present} bytes present")
            size = max((off + len(d) for off, d in parts.items()), default=0)
        buf = bytearray(size)
        got = 0
        for off, data in sorted(parts.items()):
            if off > size:
                continue
            buf[off:off + len(data)] = data[:max(0, size - off)]
            got += min(len(data), max(0, size - off))
        if got < size:
            ctx.warn(f"UF2 container file {name}: {size - got} of {size} bytes are missing")
        ctx.add_file(f"files/{name}", bytes(buf))


HANDLERS = [Uf2]
