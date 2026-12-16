"""Allwinner boot images: the eGON boot0/SPL image and the secure-boot TOC0 container.

Sources (public): U-Boot ``include/sunxi_image.h``, ``tools/sunxi_egon.c`` and ``tools/sunxi_toc0.c`` (v2025.01,
https://github.com/u-boot/u-boot), and the linux-sunxi wiki pages for the eGON and TOC0 layouts. Checked on the SPL of
the Debian ``u-boot-sunxi`` package (A64) and on images written by U-Boot's ``mkimage -T sunxi_egon`` / ``sunxi_toc0``.

eGON (``allwinner-egon``): a 96-byte header {branch instruction (ARM ``B`` or RISC-V ``J``), ``eGON.BT0`` (or ``BT1``),
check sum, length, ...}, then code up to ``length`` (a multiple of 512). The boot ROM's check is: with the check-sum field
read as 0x5f0a6c39, the 32-bit words of the first ``length`` bytes add up to the stored value; that is recomputed here.
The U-Boot SPL variant carries ``SPL`` + version at 0x14 (0.1 environment, 0.2 with a device tree name at
``dt_name_offset``, 0.3 with the DRAM size); those are read. Bytes after ``length`` (U-Boot proper written behind the SPL)
are not part of the image and are left to the carver.

TOC0 (``allwinner-toc0``): ``TOC0.GLH`` header (48 bytes: magic 0x89119800, check sum, serial, item count, length, platform)
and 32-byte item records (key item 0x00010303, certificate 0x00010101, firmware 0x00010202, each with offset, length and
``IIE;`` end marker). The check sum is the same word sum over ``length`` bytes. The key item (1336 bytes) holds a root
and a firmware RSA public key and a signature by the root key; the certificate (603 bytes) holds the firmware key, the
SHA-256 of the firmware and a signature by the firmware key. All three links are recomputed in pure Python
(PKCS#1 v1.5, SHA-256): key item signature against the root key it contains, the certificate signature against the
firmware key of the key item, and the firmware digest. They prove that the file is internally consistent, not that the
root key is the one burned into a device: ``allwinner_root_key_sha256`` is reported for comparison with the fuses. Items
of other sizes (other SoC generations) are saved and named, not verified.
"""

from __future__ import annotations

import hashlib
import struct

from ..base import Handler, NotThisFormat, read_at

STAMP = 0x5F0A6C39
EGON_HEAD = 0x60
SPL_NAMES = {1: "environment", 2: "device tree name", 3: "DRAM size"}
MAX_IMAGE = 1 << 28


def word_sum(f, offset: int, length: int, ctx=None) -> int:
    """Sum of the little-endian 32-bit words of ``length`` bytes at ``offset``, modulo 2^32."""
    total = 0
    left = length
    f.seek(offset)
    while left > 0:
        if ctx is not None:
            ctx.check()
        buf = f.read(min(1 << 20, left))
        if not buf:
            break
        buf = buf[:len(buf) - len(buf) % 4]
        if not buf:
            break
        total = (total + sum(struct.unpack(f"<{len(buf) // 4}I", buf))) & 0xFFFFFFFF
        left -= len(buf)
    return total


def checksum_verdict(f, offset: int, length: int, stored: int, avail: int, ctx=None) -> str:
    """verified / mismatch / not checked for the word sum with the check-sum word read as the stamp value."""
    if length > avail:
        return "not checked (file truncated)"
    total = word_sum(f, offset, length, ctx)
    total = (total - stored + STAMP) & 0xFFFFFFFF  # the field counts as the stamp, not as the stored value
    return "verified" if total == stored else "mismatch"


class AllwinnerEgon(Handler):
    name = "allwinner-egon"
    fmt = "allwinner-egon"
    magics = [(4, b"eGON.BT0"), (4, b"eGON.BT1")]
    priority = 54

    @staticmethod
    def _head(f, offset: int, size: int) -> dict:
        h = read_at(f, offset, EGON_HEAD)
        if len(h) < EGON_HEAD or h[4:12] not in (b"eGON.BT0", b"eGON.BT1"):
            raise NotThisFormat("eGON magic")
        insn = struct.unpack_from("<I", h, 0)[0]
        stored, length = struct.unpack_from("<II", h, 12)
        arm = insn >> 24 == 0xEA
        riscv = insn & 0xFFF == 0x6F
        if not (arm or riscv):
            raise NotThisFormat("eGON first instruction")
        if length % 512 or not 512 <= length <= MAX_IMAGE:
            raise NotThisFormat("eGON length")
        if size - offset <= EGON_HEAD:  # the extracted header.bin must not open again
            raise NotThisFormat("eGON header without code")
        return {"h": h, "stored": stored, "length": length, "arch": "arm" if arm else "riscv"}

    def probe(self, f, offset, size):
        try:
            hd = self._head(f, offset, size)
        except NotThisFormat:
            return None
        return self.match(offset, min(hd["length"], size - offset), arch=hd["arch"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2) - offset
            hd = self._head(f, offset, offset + avail)
            h, total = hd["h"], hd["length"]
            ctx.meta.update({
                "allwinner_boot": h[4:12].decode(), "allwinner_arch": hd["arch"], "allwinner_length": total,
                "allwinner_checksum": checksum_verdict(f, offset, total, hd["stored"], avail, ctx)})
            if h[20:23] == b"SPL":
                ver = h[23]
                ctx.meta["allwinner_spl_header"] = f"{ver >> 5}.{ver & 31}"
                if ver & 31 >= 2 and ver >> 5 == 0:
                    name_off = struct.unpack_from("<I", h, 0x20)[0]
                    if 0 < name_off < total:
                        raw = read_at(f, offset + name_off, 64).split(b"\0", 1)[0]
                        if raw and all(32 <= c < 127 for c in raw):
                            ctx.meta["allwinner_dt_name"] = raw.decode()
                if ver & 31 >= 3 and ver >> 5 == 0:
                    ctx.meta["allwinner_dram_mib"] = struct.unpack_from("<I", h, 0x24)[0]
            if ctx.meta["allwinner_checksum"] == "mismatch":
                ctx.warn("allwinner-egon: the check sum does not match the image (kept)")
            have = min(total, avail)
            ctx.add_file("header.bin", h)
            if have > EGON_HEAD:
                f.seek(offset + EGON_HEAD)
                ctx.add_file("code.bin", f, length=have - EGON_HEAD)
            if total > avail:
                ctx.warn(f"allwinner-egon: the header says {total} bytes, the file has {avail} (truncated)")
            ctx.consumed = have


# ---- TOC0 --------------------------------------------------------------------------------------------------------

TOC0_MAGIC = 0x89119800
ITEM_NAMES = {0x00010101: "certificate", 0x00010202: "firmware", 0x00010303: "key"}
KEY_ITEM_LEN = 1336
CERT_ITEM_LEN = 603
SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_verify(n: bytes, e: bytes, sig: bytes, digest: bytes) -> bool:
    """PKCS#1 v1.5 / SHA-256 signature check in pure Python."""
    if not n or not e or len(sig) != len(n) or len(n) < 64:
        return False
    nn, ee, ss = int.from_bytes(n, "big"), int.from_bytes(e, "big"), int.from_bytes(sig, "big")
    if ss >= nn:
        return False
    em = pow(ss, ee, nn).to_bytes(len(n), "big")
    tail = SHA256_PREFIX + digest
    pad = len(n) - len(tail) - 3
    return pad >= 8 and em == b"\x00\x01" + b"\xff" * pad + b"\x00" + tail


class AllwinnerToc0(Handler):
    name = "allwinner-toc0"
    fmt = "allwinner-toc0"
    magics = [(0, b"TOC0.GLH")]
    priority = 54

    @staticmethod
    def _head(f, offset: int, size: int) -> dict:
        h = read_at(f, offset, 48)
        if len(h) < 48 or h[:8] != b"TOC0.GLH" or h[44:48] != b"MIE;":
            raise NotThisFormat("TOC0 header")
        magic, stored, serial, status, num, length = struct.unpack_from("<6I", h, 8)
        if magic != TOC0_MAGIC or not 1 <= num <= 16 or length % 4 or not 48 + 32 * num <= length <= MAX_IMAGE:
            raise NotThisFormat("TOC0 fields")
        if size - offset <= 48 + 32 * num:  # the extracted header.bin must not open again
            raise NotThisFormat("TOC0 header without items")
        items = []
        raw = read_at(f, offset + 48, 32 * num)
        if len(raw) < 32 * num:
            raise NotThisFormat("TOC0 item table")
        for i in range(num):
            r = raw[32 * i:32 * i + 32]
            if r[28:32] != b"IIE;":
                raise NotThisFormat("TOC0 item")
            name, off, ln, st, tp, load = struct.unpack_from("<6I", r, 0)
            if off + ln > length or off < 48 + 32 * num:
                raise NotThisFormat("TOC0 item bounds")
            items.append({"name": name, "offset": off, "length": ln, "load": load})
        return {"h": h, "stored": stored, "serial": serial, "length": length, "items": items,
                "platform": h[32:36].decode("latin-1").strip("\0")}

    def probe(self, f, offset, size):
        try:
            hd = self._head(f, offset, size)
        except NotThisFormat:
            return None
        return self.match(offset, min(hd["length"], size - offset))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2) - offset
            hd = self._head(f, offset, offset + avail)
            total = hd["length"]
            ctx.meta.update({"allwinner_toc0_length": total, "allwinner_toc0_serial": hd["serial"],
                             "allwinner_toc0_items": len(hd["items"]),
                             "allwinner_checksum": checksum_verdict(f, offset, total, hd["stored"], avail, ctx)})
            if ctx.meta["allwinner_checksum"] == "mismatch":
                ctx.warn("allwinner-toc0: the check sum does not match the image (kept)")
            ctx.add_file("header.bin", read_at(f, offset, 48 + 32 * len(hd["items"])))
            bodies: dict[str, bytes] = {}
            names_used: dict[str, int] = {}
            for it in hd["items"]:
                nm = ITEM_NAMES.get(it["name"], f"item_{it['name']:08x}")
                names_used[nm] = names_used.get(nm, 0) + 1
                nm_file = nm if names_used[nm] == 1 else f"{nm}_{names_used[nm]}"
                if it["offset"] + it["length"] > avail:
                    ctx.warn(f"allwinner-toc0: item {nm} lies outside the file (truncated)")
                    continue
                f.seek(offset + it["offset"])
                meta = {"load_address": f"{it['load']:#x}"} if nm == "firmware" else {}
                if it["length"]:
                    ctx.add_file(f"{nm_file}.bin", f, length=it["length"], meta=meta)
                if names_used[nm] == 1 and it["length"] <= 1 << 20:
                    bodies[nm] = read_at(f, offset + it["offset"], it["length"])
            ctx.meta.update(self._verify(bodies, f, offset, hd, ctx))
            ctx.consumed = min(total, avail)

    @staticmethod
    def _verify(bodies: dict, f, offset: int, hd: dict, ctx) -> dict:
        out: dict = {}
        key, cert = bodies.get("key"), bodies.get("certificate")
        fw_item = next((i for i in hd["items"] if i["name"] == 0x00010202), None)
        if key is not None and len(key) == KEY_ITEM_LEN:
            vendor, n0, e0, n1, e1, siglen = struct.unpack_from("<6I", key, 0)
            k0, k1 = key[24:24 + 512], key[24 + 512:24 + 1024]
            if n0 + e0 <= 512 and n1 + e1 <= 512 and siglen == 256:
                root_n, root_e = k0[:n0], k0[n0:n0 + e0]
                fw_n, fw_e = k1[:n1], k1[n1:n1 + e1]
                sig = key[24 + 1024 + 32:]
                ok = rsa_verify(root_n, root_e, sig, hashlib.sha256(key[:24 + 1024 + 32]).digest())
                out["allwinner_key_item_signature"] = "verified against the root key it contains" if ok else "mismatch"
                out["allwinner_root_key_sha256"] = hashlib.sha256(root_n + root_e).hexdigest()
                out["allwinner_fw_key_sha256"] = hashlib.sha256(fw_n + fw_e).hexdigest()
                if cert is not None and len(cert) == CERT_ITEM_LEN:
                    ok = rsa_verify(fw_n, fw_e, cert[347:347 + 256], hashlib.sha256(cert[4:4 + 329]).digest())
                    out["allwinner_certificate_signature"] = "verified against the firmware key" if ok else "mismatch"
                    out["allwinner_certificate_key_matches"] = cert[38:38 + 256] == fw_n.rjust(256, b"\0")
                    if fw_item is not None and fw_item["length"] and fw_item["offset"] + fw_item["length"] <= f.seek(0, 2) - offset:
                        h = hashlib.sha256()
                        f.seek(offset + fw_item["offset"])
                        left = fw_item["length"]
                        while left > 0:
                            ctx.check()
                            buf = f.read(min(1 << 20, left))
                            if not buf:
                                break
                            h.update(buf)
                            left -= len(buf)
                        out["allwinner_firmware_digest"] = "verified" if h.digest() == cert[305:337] else "mismatch"
        for k, v in out.items():
            if v == "mismatch":
                ctx.warn(f"allwinner-toc0: {k.replace('allwinner_', '').replace('_', ' ')} does not verify (kept)")
        return out


HANDLERS = [AllwinnerEgon, AllwinnerToc0]
