"""Marvell MVEBU boot image (``kwbimage``): Kirkwood / Dove (header v0) and Armada 370, XP, 375, 38x, 39x (header v1).

Source: U-Boot ``tools/kwbimage.h`` and ``tools/kwbimage.c`` (v2025.01): the 32-byte main header {block id (boot
medium), flags, NAND page size, block size, version, header size, source offset, destination and execution address, ...,
8-bit sum}, the optional headers of v1 (secure 0x1, binary 0x2, register set 0x3, chained by a "next" word at their end)
or the extension and binary headers of v0, then the payload at the source offset: ``block size`` bytes, the last four of
which are the 32-bit word sum of the rest. Both sums are recomputed (the header sum over the header size for v1 and over
the main header for v0; the payload sum when the payload is in the file). Secure headers (signed images) are saved and
named; their RSA signatures are not checked.

Verified on images written by ``mkimage -T kwbimage`` (v0 NAND, v1 SPI and UART); no real vendor image was available, so
this is **not verified on a real sample**. SATA images (source offset in 512-byte sectors) and PCIe images (source offset
0xFFFFFFFF, payload behind the header) are placed by those rules without a sample.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

BOOT_IDS = {0x4D: "i2c", 0x5A: "spi", 0x8B: "nand", 0x78: "sata", 0x9C: "pcie", 0x69: "uart", 0xAE: "sdio"}
OPT_TYPES = {1: "secure", 2: "binary", 3: "register"}
MAIN = 32
MAX_HEADER = 1 << 20
MAX_PAYLOAD = 1 << 28
V0_EXT = 0x1E0
V0_BIN = 0x800


def header_size(h: bytes) -> int:
    if h[8] == 0:
        ext, binc = h[0x1E], h[0x1D]
        return MAIN + ext * V0_EXT + (max(ext - 1, 0) * 0x20) + binc * V0_BIN
    return (h[9] << 16) | struct.unpack_from("<H", h, 10)[0]


def parse_main(f, offset: int, size: int) -> dict:
    h = read_at(f, offset, MAIN)
    if len(h) < MAIN or h[0] not in BOOT_IDS or h[8] not in (0, 1):
        raise NotThisFormat("main header")
    hsz = header_size(h)
    if not MAIN <= hsz <= MAX_HEADER:
        raise NotThisFormat("header size")
    csum_len = MAIN if h[8] == 0 else hsz
    block = read_at(f, offset, csum_len)
    if len(block) < csum_len or (sum(block) - h[0x1F]) & 0xFF != h[0x1F]:
        raise NotThisFormat("header sum")
    blocksize = struct.unpack_from("<I", h, 4)[0]
    srcaddr, dest, execa = struct.unpack_from("<III", h, 12)
    if blocksize < 4 or blocksize % 4 or blocksize > MAX_PAYLOAD:
        raise NotThisFormat("block size")
    boot = BOOT_IDS[h[0]]
    if srcaddr == 0xFFFFFFFF:
        src = hsz
    elif boot == "sata":
        src = srcaddr * 512
    else:
        src = srcaddr
    if src < MAIN or src > MAX_PAYLOAD or (h[8] == 1 and boot != "sata" and src < hsz):
        raise NotThisFormat("source offset")
    return {"h": h, "hsz": hsz, "blocksize": blocksize, "src": src, "dest": dest, "exec": execa, "boot": boot,
            "version": h[8]}


def opt_headers(f, offset: int, hd: dict) -> list[tuple[int, int, int]]:
    """(type, offset, size) of the v1 optional headers inside the header."""
    out: list[tuple[int, int, int]] = []
    if hd["version"] != 1 or not hd["h"][0x1E]:
        return out
    pos = MAIN
    while pos + 8 <= hd["hsz"] and len(out) < 16:
        h = read_at(f, offset + pos, 4)
        if len(h) < 4:
            break
        typ, sz = h[0], (h[1] << 16) | struct.unpack_from("<H", h, 2)[0]
        if sz < 8 or pos + sz > hd["hsz"]:
            break
        out.append((typ, pos, sz))
        nxt = read_at(f, offset + pos + sz - 4, 4)
        pos += sz
        if len(nxt) < 4 or nxt[0] == 0:
            break
    return out


class MarvellKwb(Handler):
    name = "marvell-kwbimage"
    fmt = "marvell-kwbimage"
    magics = [(0, bytes([b])) for b in sorted(BOOT_IDS)]
    carvable = False
    priority = 40

    def probe(self, f, offset, size):
        if offset != 0:
            return None
        try:
            hd = parse_main(f, offset, size)
        except NotThisFormat:
            return None
        if size <= hd["hsz"]:  # the extracted header.bin must not open again
            return None
        return self.match(offset, min(size, hd["src"] + hd["blocksize"]), boot=hd["boot"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2)
            hd = parse_main(f, 0, avail)
            end = hd["src"] + hd["blocksize"]
            ctx.meta.update({"kwb_version": hd["version"], "kwb_boot_from": hd["boot"], "kwb_header_size": hd["hsz"],
                             "kwb_load_address": f"{hd['dest']:#x}", "kwb_exec_address": f"{hd['exec']:#x}",
                             "kwb_header_sum": "verified"})
            ctx.add_file("header.bin", read_at(f, 0, min(hd["hsz"], avail)))
            for typ, pos, sz in opt_headers(f, 0, hd):
                name = OPT_TYPES.get(typ, f"type{typ}")
                ctx.add_file(f"opt_header_{pos:04x}_{name}.bin", read_at(f, pos, sz))
                ctx.meta[f"kwb_has_{name}_header"] = True
            if ctx.meta.get("kwb_has_secure_header"):
                ctx.meta["kwb_signed"] = True
            body = min(end, avail) - hd["src"]  # the last four bytes of a whole image are the sum, not payload
            if body > 0:
                f.seek(hd["src"])
                ctx.add_file("payload.bin", f, length=min(hd["blocksize"] - 4, body))
            if end > avail:
                ctx.meta["kwb_payload_sum"] = "not checked (file truncated)"
                ctx.warn(f"marvell-kwbimage: the header says the payload ends at {end}, the file has {avail} (truncated)")
            else:
                total = 0
                f.seek(hd["src"])
                left = hd["blocksize"] - 4
                while left > 0:
                    ctx.check()
                    buf = f.read(min(1 << 20, left))
                    if not buf:
                        break
                    total = (total + sum(struct.unpack(f"<{len(buf) // 4}I", buf[:len(buf) // 4 * 4]))) & 0xFFFFFFFF
                    left -= len(buf)
                stored = struct.unpack("<I", read_at(f, end - 4, 4))[0]
                ctx.meta["kwb_payload_sum"] = "verified" if stored == total else "mismatch"
                if stored != total:
                    ctx.warn("marvell-kwbimage: the payload word sum does not match (kept)")
            ctx.consumed = min(end, avail)


HANDLERS = [MarvellKwb]
