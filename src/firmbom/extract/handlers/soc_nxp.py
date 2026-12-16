"""NXP i.MX boot images: the HAB-era IVT image (i.MX 5/6/7/8M, RT) and the AHAB container (i.MX 8/8X/9).

Sources (public): the i.MX reference manuals' "Boot ROM" chapters (image vector table, boot data, device configuration
data), NXP application note AN4581 (HAB: IVT, CSF), and the open-source writers ``tools/imximage.[ch]`` and
``tools/imx8image.[ch]`` of U-Boot and ``imx-mkimage`` (https://github.com/nxp-imx/imx-mkimage) for the container.
Layouts were read here and re-implemented; reference files were produced with U-Boot's ``mkimage`` 2025.10
(``-T imximage``, ``-T imx8mimage``, ``-T imx8image``), see ``tests/fixtures/soc/README.md``.

IVT image (``nxp-imx-ivt``): at the IVT {header 0x402000D1 + 0..3 (little endian bytes ``D1 00 20 4x``), entry,
reserved, dcd pointer, boot data pointer, self pointer, csf pointer, reserved}, 32 bytes, then boot data {start, length,
plugin}, then the DCD (``D2`` len(BE16) version, commands ``CC`` write, ``CF`` check, ``C0`` nop, ``B2`` unlock). All
pointers are load addresses: ``self`` is where the IVT itself sits, so a pointer P is at ``P - self`` from the IVT;
``start`` is where the boot device's image begins (typically ``self - 0x400``, the first KiB of the card) and
``start + length`` where it ends. The payload (SPL, U-Boot, a plugin) is emitted from the IVT's entry address when that
lies inside the image after the headers, else from the end of the DCD. The CSF (a HAB signature script, tag ``D4``) is
emitted when it is inside the image; with a non-zero CSF pointer and tag ``D4`` the image is recorded as signed. A CSF
pointer to an area that holds no CSF (zeros: space the image builder reserved) is recorded as "reserved, empty".

AHAB container (``nxp-ahab``): container header {version u8, length u16, tag 0x87, flags u32, sw_version u16,
fuse_version u8, num_images u8, signature block offset u16, reserved u16}, then ``num_images`` 128-byte entries
{offset u32, size u32, load address u64, entry u64, flags u32, metadata u32, hash[64], iv[32]}, then the signature block
(tag 0x90, 16-byte header; an empty one is only that header). Image ``offset`` counts from the container header. The
flags give the image type (bits 3:0: 3 executable, 4 data, 5 DDR init, 6 SECO firmware, 7 provisioning, 8 DEK), the core
(bits 7:4) and the hash algorithm (bits 10:8: 0 SHA-256, 1 SHA-384, 2 SHA-512); each image's hash is recomputed and
compared. Further containers (a flash image carries one per boot stage) are read at the next 1 KiB boundary after the
header while it stays below the first image.

A container whose signature block carries a DEK blob holds encrypted images: their hash covers the cipher text, so it
still verifies; the images are stored as they are, flagged ``encrypted`` in their metadata, with a warning that they
cannot be opened without the key. Not verified on a real sample (the writer's output has no DEK).
"""

from __future__ import annotations

import hashlib
import struct

from ..base import Handler, NotThisFormat, read_at

IVT_LEN = 32
BOOT_DATA_LEN = 12
MAX_BACK = 0x10000  # how far before the IVT the image's first byte (``start``) may lie
MAX_DCD = 1768  # HAB's limit for a DCD
DCD_TAG, CSF_TAG = 0xD2, 0xD4
AHAB_TAG, AHAB_SIG_TAG = 0x87, 0x90
AHAB_HDR = 16
AHAB_ENTRY = 128
MAX_AHAB_IMAGES = 32
MAX_CONTAINERS = 8
HASHES = {0: ("sha256", 32), 1: ("sha384", 48), 2: ("sha512", 64)}
IMG_TYPES = {3: "executable", 4: "data", 5: "ddr_init", 6: "seco_firmware", 7: "provisioning", 8: "dek"}
CORES = {1: "scu", 2: "cm4_0", 3: "cm4_1", 4: "cortex_a", 5: "cortex_a72", 6: "seco"}


def dcd_summary(dcd: bytes) -> dict:
    """Counts of the commands of a DCD; raises ValueError when its length fields do not hold together."""
    if len(dcd) < 4 or dcd[0] != DCD_TAG or dcd[3] not in (0x40, 0x41, 0x42):
        raise ValueError("DCD header")
    total = struct.unpack_from(">H", dcd, 1)[0]
    if not 4 <= total <= min(len(dcd), MAX_DCD):
        raise ValueError("DCD length")
    pos, writes, checks, other = 4, 0, 0, 0
    while pos + 4 <= total:
        tag, ln = dcd[pos], struct.unpack_from(">H", dcd, pos + 1)[0]
        if ln < 4 or pos + ln > total:
            raise ValueError("DCD command length")
        width = dcd[pos + 3] & 7
        if tag == 0xCC and width in (1, 2, 4):
            writes += (ln - 4) // 8
        elif tag == 0xCF and width in (1, 2, 4):
            checks += 1
        else:
            other += 1
        pos += ln
    if pos != total:
        raise ValueError("DCD does not end on a command")
    return {"dcd_length": total, "dcd_writes": writes, "dcd_checks": checks, "dcd_other_commands": other}


class IvtImage:
    """The IVT of one image and where everything is relative to the IVT (file offsets, from the IVT start)."""

    def __init__(self, f, offset: int, avail: int):
        raw = read_at(f, offset, IVT_LEN + BOOT_DATA_LEN)
        if len(raw) < IVT_LEN + BOOT_DATA_LEN or raw[0] != 0xD1 or raw[1:3] != b"\x00\x20" or not 0x40 <= raw[3] <= 0x43:
            raise NotThisFormat("IVT header")
        self.hab_version = raw[3]
        _hdr, self.entry, _r1, self.dcd_ptr, self.bd_ptr, self.self_, self.csf_ptr, _r2 = struct.unpack_from("<8I", raw)
        self.start, self.length, self.plugin = struct.unpack_from("<3I", raw, IVT_LEN)
        if not self.self_ or not self.entry or self.self_ % 4:
            raise NotThisFormat("IVT self/entry")
        if self.bd_ptr != self.self_ + IVT_LEN:
            raise NotThisFormat("boot data pointer")
        if self.dcd_ptr and not self.self_ + IVT_LEN + BOOT_DATA_LEN <= self.dcd_ptr < self.self_ + 0x2000:
            raise NotThisFormat("dcd pointer")
        if not 0 <= self.self_ - self.start <= MAX_BACK or self.plugin > 1:
            raise NotThisFormat("boot data start")
        self.back = self.self_ - self.start
        if not self.back + IVT_LEN + BOOT_DATA_LEN <= self.length <= 1 << 31:
            raise NotThisFormat("boot data length")
        if self.csf_ptr and not self.self_ < self.csf_ptr:
            raise NotThisFormat("csf pointer")
        self.span = self.length - self.back  # bytes from the IVT to the end of the image
        self.have = min(self.span, avail)

    def at(self, ptr: int) -> int:
        return ptr - self.self_


class NxpImx(Handler):
    name = "nxp-imx-ivt"
    fmt = "nxp-imx-boot"
    magics = [(0, bytes([0xD1, 0x00, 0x20, v])) for v in range(0x40, 0x44)]
    priority = 55

    def probe(self, f, offset, size):
        try:
            ivt = IvtImage(f, offset, size - offset)
            if ivt.dcd_ptr:
                dcd_summary(read_at(f, offset + ivt.at(ivt.dcd_ptr), MAX_DCD) if ivt.at(ivt.dcd_ptr) + 4 <= ivt.have
                            else b"")
        except (NotThisFormat, ValueError):
            return None
        return self.match(offset, ivt.have, hab_version=hex(ivt.hab_version))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            ivt = IvtImage(f, offset, f.seek(0, 2) - offset)
            meta = {"nxp_ivt_version": hex(ivt.hab_version), "nxp_entry": f"{ivt.entry:#x}",
                    "nxp_self": f"{ivt.self_:#x}", "nxp_image_start": f"{ivt.start:#x}",
                    "nxp_image_length": ivt.length, "nxp_plugin": bool(ivt.plugin)}
            if ivt.have < ivt.span:
                short = ivt.span - ivt.have
                meta["nxp_unstored_tail"] = short
                if short >= 0x1000:  # less than a flash page is the padding a builder leaves out of the file
                    ctx.warn(f"nxp-imx: boot data says {ivt.span} bytes from the IVT, the file has {ivt.have} "
                             "(truncated)")
            ctx.add_file("ivt.bin", read_at(f, offset, IVT_LEN))
            ctx.add_file("boot_data.bin", read_at(f, offset + IVT_LEN, BOOT_DATA_LEN))
            hdr_end = IVT_LEN + BOOT_DATA_LEN
            hdr_end = self._dcd(ctx, f, offset, ivt, meta, hdr_end)
            self._csf(ctx, f, offset, ivt, meta)
            poff = ivt.at(ivt.entry)
            payload_from = poff if hdr_end <= poff < ivt.have else hdr_end
            meta["nxp_payload_from"] = "ivt entry address" if payload_from == poff else "end of the DCD"
            end = ivt.have
            if ivt.csf_ptr and payload_from < ivt.at(ivt.csf_ptr) < end:
                end = ivt.at(ivt.csf_ptr)  # the CSF region is not payload
            if end > payload_from:
                f.seek(offset + payload_from)
                ctx.add_file("payload.bin", f, length=end - payload_from,
                             meta={"load_address": f"{ivt.self_ + payload_from:#x}"})
            ctx.meta.update(meta)
            ctx.consumed = ivt.have

    @staticmethod
    def _dcd(ctx, f, offset: int, ivt: IvtImage, meta: dict, hdr_end: int) -> int:
        if not ivt.dcd_ptr:
            meta["nxp_dcd"] = "absent"
            return hdr_end
        pos = ivt.at(ivt.dcd_ptr)
        raw = read_at(f, offset + pos, min(MAX_DCD, max(0, ivt.have - pos)))
        try:
            info = dcd_summary(raw)
        except ValueError as e:
            meta["nxp_dcd"] = f"unreadable ({e})"
            ctx.warn(f"nxp-imx: DCD at {ivt.dcd_ptr:#x} is not readable: {e}")
            return hdr_end
        meta["nxp_dcd"] = "present"
        meta.update({f"nxp_{k}": v for k, v in info.items()})
        ctx.add_file("dcd.bin", raw[:info["dcd_length"]], meta=info)
        return max(hdr_end, pos + info["dcd_length"])

    @staticmethod
    def _csf(ctx, f, offset: int, ivt: IvtImage, meta: dict) -> None:
        if not ivt.csf_ptr:
            meta["nxp_signed"] = False
            meta["nxp_csf"] = "no csf pointer"
            return
        pos = ivt.at(ivt.csf_ptr)
        head = read_at(f, offset + pos, 4) if pos + 4 <= ivt.have else b""
        if len(head) == 4 and head[0] == CSF_TAG:
            ln = struct.unpack_from(">H", head, 1)[0]
            if 4 <= ln <= ivt.have - pos:
                ctx.add_file("csf.bin", read_at(f, offset + pos, ln), meta={"hab_csf_version": hex(head[3])})
                meta["nxp_signed"] = True
                meta["nxp_csf"] = f"HAB CSF, {ln} bytes"
                return
            meta["nxp_signed"] = True
            meta["nxp_csf"] = "HAB CSF header found, length outside the image"
            ctx.warn("nxp-imx: CSF length does not fit the image")
            return
        meta["nxp_signed"] = False
        meta["nxp_csf"] = ("reserved, empty (pointer to zeros)" if head and not any(head)
                           else "pointer outside the image" if not head else "pointer to something other than a CSF")


# ---- AHAB container ----------------------------------------------------------------------------------------------

class Container:
    def __init__(self, f, pos: int, avail: int):
        raw = read_at(f, pos, AHAB_HDR)
        if len(raw) < AHAB_HDR or raw[3] != AHAB_TAG or raw[0] > 2:
            raise NotThisFormat("AHAB header")
        self.version = raw[0]
        self.length = struct.unpack_from("<H", raw, 1)[0]
        self.flags, self.sw_version, self.fuse_version, self.count, self.sig_off, rsv = struct.unpack_from("<IHBBHH", raw, 4)
        if not 1 <= self.count <= MAX_AHAB_IMAGES or rsv != 0:
            raise NotThisFormat("AHAB image count")
        table_end = AHAB_HDR + self.count * AHAB_ENTRY
        if self.sig_off not in (0, table_end) or not table_end <= self.length <= avail:
            raise NotThisFormat("AHAB lengths")
        table = read_at(f, pos + AHAB_HDR, self.count * AHAB_ENTRY)
        if len(table) != self.count * AHAB_ENTRY:
            raise NotThisFormat("AHAB image table")
        self.images = []
        for i in range(self.count):
            off, size, load, entry, fl, meta = struct.unpack_from("<IIQQII", table, i * AHAB_ENTRY)
            self.images.append({"index": i, "offset": off, "size": size, "load": load, "entry": entry, "flags": fl,
                                "meta": meta, "hash": table[i * AHAB_ENTRY + 32:i * AHAB_ENTRY + 96]})
        self.table_end = table_end

    def sig_block(self, f, pos: int) -> bytes:
        if not self.sig_off or self.sig_off >= self.length:
            return b""
        return read_at(f, pos + self.sig_off, self.length - self.sig_off)


def _hash_range(f, algo: str, pos: int, n: int, ctx) -> bytes:
    h = hashlib.new(algo)
    f.seek(pos)
    while n > 0:
        ctx.check()
        buf = f.read(min(1 << 20, n))
        if not buf:
            break
        h.update(buf)
        n -= len(buf)
    return h.digest()


class NxpAhab(Handler):
    name = "nxp-ahab"
    fmt = "nxp-ahab"
    magics = [(3, bytes([AHAB_TAG]))]
    carvable = False  # a single tag byte is no magic; the container is read at the start of a file
    priority = 55

    def probe(self, f, offset, size):
        avail = size - offset
        try:
            c = Container(f, offset, avail)
        except NotThisFormat:
            return None
        # an image either is empty or starts after the header and has a sane size; a file cut short is still named
        if not any(i["size"] for i in c.images) or any(
                i["size"] and (i["offset"] < c.length or i["offset"] % 4 or i["offset"] + i["size"] > 1 << 32)
                for i in c.images):
            return None
        end = min(avail, max([c.length] + [i["offset"] + i["size"] for i in c.images if i["size"]]))
        return self.match(offset, end, containers_version=c.version, images=c.count)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2) - offset
            pos, found, end = 0, 0, 0
            first = Container(f, offset, avail)
            limit = min((i["offset"] for i in first.images if i["size"]), default=avail)
            while True:
                c = first if found == 0 else None
                if c is None:
                    try:
                        c = Container(f, offset + pos, avail - pos)
                    except NotThisFormat:
                        break
                end = max(end, pos + self._one(ctx, f, offset + pos, c, found, avail - pos))
                found += 1
                pos = (pos + c.length + 0x3FF) & ~0x3FF
                if found >= MAX_CONTAINERS or pos + AHAB_HDR >= min(limit, avail):
                    break
            ctx.meta.update({"nxp_ahab_containers": found})
            ctx.consumed = min(end, avail)

    def _one(self, ctx, f, pos: int, c: Container, n: int, avail: int) -> int:
        d = f"container_{n}/"
        sigblk = c.sig_block(f, pos)
        signed = len(sigblk) >= AHAB_HDR and any(sigblk[4:10])  # certificate, SRK table or signature offset set
        encrypted = len(sigblk) >= AHAB_HDR and struct.unpack_from("<H", sigblk, 10)[0] != 0
        ctx.add_file(f"{d}header.bin", read_at(f, pos, c.table_end),
                     meta={"ahab_version": c.version, "ahab_flags": f"{c.flags:#x}", "sw_version": c.sw_version,
                           "fuse_version": c.fuse_version, "images": c.count, "signed": signed})
        if sigblk:
            ctx.add_file(f"{d}signature_block.bin", sigblk, meta={"signed": signed, "has_dek_blob": encrypted})
        top = c.length
        checks = []
        for img in c.images:
            ctx.check()
            fl = img["flags"]
            algo, dlen = HASHES.get((fl >> 8) & 7, (None, 0))
            kind = IMG_TYPES.get(fl & 0xF, f"type{fl & 0xF}")
            core = CORES.get((fl >> 4) & 0xF, f"core{(fl >> 4) & 0xF}")
            if not img["size"] or img["offset"] + img["size"] > avail:
                if img["size"]:
                    ctx.warn(f"nxp-ahab: image {img['index']} ({kind}) lies outside the file (truncated)")
                continue
            verdict = "unknown hash algorithm"
            if algo:
                got = _hash_range(f, algo, pos + img["offset"], img["size"], ctx)
                verdict = "verified" if got == img["hash"][:dlen] else "mismatch"
            checks.append(verdict)
            f.seek(pos + img["offset"])
            ctx.add_file(f"{d}image_{img['index']:02d}_{core}_{kind}.bin", f, length=img["size"],
                         meta={"load_address": f"{img['load']:#x}", "entry": f"{img['entry']:#x}",
                               "ahab_hash": algo or "?", "ahab_hash_check": verdict, "core": core, "image_type": kind,
                               "encrypted": encrypted and kind != "dek"})
            top = max(top, img["offset"] + img["size"])
        bad = checks.count("mismatch")
        if bad:
            ctx.warn(f"nxp-ahab: {bad} image(s) of container {n} do not match their hash (kept)")
        if encrypted:
            ctx.warn(f"nxp-ahab: container {n} has a DEK blob: images are encrypted and are stored as they are")
        ctx.meta[f"nxp_ahab_container_{n}_hash_check"] = ("mismatch" if bad else "verified" if checks else "no images")
        return top


HANDLERS = [NxpImx, NxpAhab]
