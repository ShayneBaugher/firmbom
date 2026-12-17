"""SoC boot-ROM image headers and what they say about secure boot.

The boot ROM of an SoC loads the first-stage image through a vendor header; whether that image must be
signed (or is encrypted) is the root of the device's secure-boot chain. Each header found is a firmware
component with ``firmbom:secure_boot`` facts:

- NXP i.MX6/7/8M IVT: {u8 0xD1, u16 BE 0x0020, u8 0x40-0x43} then u32 entry, reserved, dcd, boot_data, self,
  csf, reserved. ``csf`` non-zero: a HAB Command Sequence File (tag 0xD4) signs the image.
- NXP i.MX8/8X/9 AHAB container: {u8 version 0, u16 length, u8 0x87}, u32 flags, u16 sw_version, u8
  fuse_version, u8 num_images, u16 signature block offset; the signature block has tag 0x90.
- Xilinx Zynq-7000 / ZynqMP BOOT.BIN: 0xAA995566 at 0x20, "XNLX" at 0x24, key source at 0x28 (0xA5C3C5A3
  eFuse, 0x3A5C3C5A BBRAM, others for ZynqMP, 0 = not encrypted), header checksum at 0x48 = ~sum(0x20..0x44).
- Allwinner: "eGON.BT0" at 4 (an unsigned boot0/SPL) or "TOC0.GLH" at 0 (a secure-boot TOC0 package).
- STMicroelectronics STM32MP1: "STM2" at 0, ECDSA signature at 4, version at 0x60, option flags at 0x64
  (bit 0 = signature not checked), ECDSA algorithm at 0x68 (1 = P-256, 2 = brainpool P-256).
- Rockchip idbloader: "RKNS" v2 header, or the legacy RC4-scrambled header (magic 0x0FF0AA55).
- TI K3 (AM6x/J7): an X.509 boot certificate carrying TI's boot-sequence extension OID.

Headers are looked for at the offsets each boot ROM reads from: 0 in a boot file, and 0x400, 0x8000,
0x8400 (i.MX SD/eMMC) or 0x2000 / 0x10000 (Allwinner, STM32) in a whole-disk image.
"""

from __future__ import annotations

import struct

from ...model import Candidate, Evidence
from ._util import item

HEAD = 0x10400
OFFSETS = (0, 0x400, 0x1000, 0x2000, 0x8000, 0x8400, 0x10000)
SCAN_FMTS = {None, "data", "mbr", "gpt", "firmware"}
MAX_FILE = 256 << 20


def imx_ivt(buf: bytes, off: int) -> dict | None:
    h = buf[off:off + 32]
    if len(h) < 32 or h[0] != 0xD1 or h[1:3] != b"\x00\x20" or not 0x40 <= h[3] <= 0x43:
        return None
    entry, _r1, dcd, boot_data, self_, csf, _r2 = struct.unpack_from("<7I", h, 4)
    if not self_ or not entry or not boot_data or not 0x20 <= boot_data - self_ < 0x1000:
        return None
    if dcd and not 0 < dcd - self_ < 0x2000:
        return None
    info = {"format": "nxp-imx-ivt", "entry": f"{entry:#x}", "load": f"{self_:#x}"}
    bd = off + (boot_data - self_)
    if bd + 12 <= len(buf):
        start, length, _plugin = struct.unpack_from("<3I", buf, bd)
        if length:
            info["image_size"] = str(length)
    if csf:
        c = off + (csf - self_)
        tag = buf[c] if 0 <= c < len(buf) else None
        info["signed"] = "true" if tag in (0xD4, None) else "unknown"
        info["scheme"] = "NXP HAB" + (" (CSF in image)" if tag == 0xD4 else "")
    else:
        info["signed"] = "false"
        info["scheme"] = "NXP HAB (no CSF: image not signed)"
    return info


def imx_ahab(buf: bytes, off: int) -> dict | None:
    h = buf[off:off + 16]
    if len(h) < 16 or h[0] != 0x00 or h[3] != 0x87:
        return None
    length = struct.unpack_from("<H", h, 1)[0]
    flags, sw_version, fuse_version, num_images, sig_off = struct.unpack_from("<IHBBH", h, 4)
    if not 16 <= length <= 0x2000 or not 1 <= num_images <= 8 or length < 16 + 128 * num_images:
        return None
    if sig_off and not 16 + 128 * num_images <= sig_off < 0x2000:
        return None
    signed = False
    if sig_off and off + sig_off + 4 <= len(buf):
        sb = buf[off + sig_off:off + sig_off + 4]
        signed = sb[0] == 0x00 and sb[3] == 0x90
    return {"format": "nxp-ahab-container", "signed": "true" if signed else "false",
            "scheme": "NXP AHAB" + ("" if signed else " (no signature block)"),
            "sw_version": str(sw_version), "fuse_version": str(fuse_version), "images": str(num_images),
            "srk_set": str(flags & 0x3)}


_ZYNQ_KEYS = {0: "none", 0xA5C3C5A3: "eFuse", 0x3A5C3C5A: "BBRAM", 0xA5C3C5A5: "eFuse black key",
              0xA5C3C5A7: "eFuse grey key", 0x3A5C3C59: "BBRAM black key", 0x3A5C3C57: "BBRAM grey key",
              0xA35C7C53: "boot header black key", 0xA35C7CA5: "boot header grey key",
              0xA35C7C5A: "boot header key"}


def zynq_bootbin(buf: bytes, off: int) -> dict | None:
    h = buf[off:off + 0x4C]
    if len(h) < 0x4C or h[0x20:0x24] != b"\x66\x55\x99\xaa" or h[0x24:0x28] != b"XNLX":
        return None
    words = struct.unpack_from("<10I", h, 0x20)
    if (~sum(words) & 0xFFFFFFFF) != struct.unpack_from("<I", h, 0x48)[0]:
        return None
    key = words[2]
    enc = _ZYNQ_KEYS.get(key, f"{key:#x}")
    return {"format": "xilinx-boot-image", "encrypted": "false" if key == 0 else "true", "key_source": enc,
            "scheme": "Xilinx boot header", "signed": "unknown"}


def allwinner(buf: bytes, off: int) -> dict | None:
    if buf[off + 4:off + 12] == b"eGON.BT0":
        length = struct.unpack_from("<I", buf, off + 16)[0] if off + 20 <= len(buf) else 0
        if not 0x200 <= length <= 0x100000:
            return None
        return {"format": "allwinner-egon", "signed": "false", "scheme": "Allwinner eGON (boot0, not signed)",
                "image_size": str(length)}
    if buf[off:off + 8] == b"TOC0.GLH":
        return {"format": "allwinner-toc0", "signed": "true", "scheme": "Allwinner TOC0 (secure boot)"}
    return None


def stm32mp(buf: bytes, off: int) -> dict | None:
    h = buf[off:off + 0x100]
    if len(h) < 0x100 or h[:4] != b"STM2":
        return None
    hdr_version, length, entry, _r, load, _r2, version, option, algo = struct.unpack_from("<IIIIIIIII", h, 0x48)
    if hdr_version not in (0x00010000, 0x00020000, 0x00020100, 0x00020200) or not length:
        return None
    sig_zero = h[4:0x44] == bytes(64)
    checked = not option & 1
    return {"format": "stm32mp-image", "signed": "true" if checked and not sig_zero else "false",
            "scheme": "STM32MP header" + ("" if checked else " (signature check disabled)"),
            "image_version": str(version), "ecdsa": {1: "P-256", 2: "brainpoolP256"}.get(algo, str(algo)),
            "entry": f"{entry:#x}", "load": f"{load:#x}", "image_size": str(length)}


_RK_RC4_KEY = bytes([124, 78, 3, 4, 85, 5, 9, 7, 45, 44, 123, 56, 23, 13, 23, 17])


def _rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


# Same key and magic every time, so the scrambled first word is a constant to match before decrypting.
_RK_SCRAMBLED_MAGIC = _rc4(_RK_RC4_KEY, struct.pack("<I", 0x0FF0AA55))


def rockchip(buf: bytes, off: int) -> dict | None:
    """Rockchip idbloader: "RKNS" v2 header (RK3568 and later; boot_flag low nibble = hash type) or the
    legacy 512-byte header, RC4-scrambled with the boot ROM's fixed key, whose magic is 0x0FF0AA55."""
    h = buf[off:off + 512]
    if len(h) < 512:
        return None
    if h[:4] == b"RKNS":
        size_nimage, boot_flag = struct.unpack_from("<II", h, 4)
        n = size_nimage >> 16
        if not 1 <= n <= 4:
            return None
        return {"format": "rockchip-idb", "signed": "unknown", "scheme": "Rockchip RKNS header",
                "hash": {1: "SHA-256", 2: "SHA-512"}.get(boot_flag & 0xF, "none"), "images": str(n)}
    if h[:4] == _RK_SCRAMBLED_MAGIC:
        d = _rc4(_RK_RC4_KEY, h)
        if struct.unpack_from("<I", d, 0)[0] == 0x0FF0AA55:
            return {"format": "rockchip-idb", "signed": "false", "scheme": "Rockchip idbloader (legacy header)"}
    return None


# DER OID 1.3.6.1.4.1.294.1.1 (TI boot sequence extension) in a K3 boot certificate.
_TI_K3_OID = bytes.fromhex("06092b06010401822601 01".replace(" ", ""))


def ti_k3(buf: bytes, off: int) -> dict | None:
    h = buf[off:off + 0x1000]
    if len(h) < 64 or h[0] != 0x30 or h[1] not in (0x82, 0x83) or _TI_K3_OID not in h:
        return None
    return {"format": "ti-k3-x509", "signed": "true", "scheme": "TI K3 X.509 boot certificate"}


PARSERS = (imx_ivt, imx_ahab, zynq_bootbin, allwinner, stm32mp, rockchip, ti_k3)
NAMES = {"nxp-imx-ivt": "imx-boot-image", "nxp-ahab-container": "imx-ahab-container",
         "xilinx-boot-image": "xilinx-boot-image", "allwinner-egon": "allwinner-boot0",
         "allwinner-toc0": "allwinner-toc0", "stm32mp-image": "stm32mp-boot-image",
         "rockchip-idb": "rockchip-idbloader", "ti-k3-x509": "ti-k3-boot-image"}


def find_boot_headers(buf: bytes) -> list[tuple[int, dict]]:
    out = []
    for off in OFFSETS:
        if off >= len(buf):
            break
        for parse in PARSERS:
            try:
                info = parse(buf, off)
            except (struct.error, IndexError):
                info = None
            if info:
                out.append((off, info))
                break
    return out


def detect_soc_boot(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[str] = set()
    for n in view.tree.nodes:
        with item(facts, n.path):
            if n.kind != "file" or not n.sha256 or n.sha256 in seen or n.fmt not in SCAN_FMTS:
                continue
            if not 32 <= (n.size or 0) <= MAX_FILE and n.fmt not in ("mbr", "gpt"):
                continue
            seen.add(n.sha256)
            try:
                buf = view.read(n, HEAD)
            except OSError:
                continue
            for off, info in find_boot_headers(buf):
                fmt = info.pop("format")
                scheme = info.pop("scheme")
                props = {"firmbom:secure_boot": scheme, **{f"firmbom:boot_{k}": v for k, v in info.items()}}
                out.append(Candidate(
                    name=NAMES[fmt], version=None, type="firmware", origin="unknown", purl_type="generic",
                    files=[n.path], owns_files=False, group_key=f"soc-boot:{n.path}:{off}",
                    evidence=[Evidence("secure-boot:" + fmt, scheme, f"{n.path}#0x{off:x}", f"{fmt} header at {off:#x}",
                                       0.85)],
                    properties=props))
    return out


DETECTORS = [detect_soc_boot]
