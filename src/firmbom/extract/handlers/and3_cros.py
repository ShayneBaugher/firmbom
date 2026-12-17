"""Chrome OS kernel partition: a vboot keyblock, a kernel preamble and the signed kernel blob.

Layout (vboot_reference, ``firmware/2lib/include/2struct.h`` and ``futility/kernel_blob.h``,
https://chromium.googlesource.com/chromiumos/platform/vboot_reference/):

    [keyblock "CHROMEOS" v2.x, keyblock_size][preamble v2.0-2.2, preamble_size][body, body_signature.data_size]
    body = kernel | config (4096, the command line) | params (4096, x86 zero page) | bootloader | vmlinuz header

The keyblock carries the data key (RSA, vboot packed form: word count, n0inv, modulus, rr); the preamble is signed by
it and states the body signature. Checks run with the keys the image itself carries: the keyblock SHA-512 hash, the
preamble signature and the body signature under the data key (PKCS#1 v1.5, public exponent 65537, as vboot does).
The keyblock signature is made with the root key, which is not in the image: it is named, not verified.
The body is split into ``kernel``, ``config`` (the command line, also recorded), ``params.bin``, ``bootloader.bin``
and ``vmlinuz_header.bin``; on x86 the real-mode header and the kernel are joined into ``vmlinuz`` when the result
carries the ``HdrS`` boot signature and a length that agrees with it. Checked against ``futility vbutil_kernel --pack``
and ``--verify`` output (x86 with a real distribution bzImage, arm with a stand-in blob).
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any

from ..base import ExtractContext, Handler, NotThisFormat, read_at
from .partitions import copy_region

MAGIC = b"CHROMEOS"
KEYBLOCK_FIXED = 112
PREAMBLE_MIN = 96
MAX_STRUCT = 1 << 20
CONFIG_SIZE = PARAMS_SIZE = 4096
ALGS = {0: (1024, "sha1"), 1: (1024, "sha256"), 2: (1024, "sha512"), 3: (2048, "sha1"), 4: (2048, "sha256"),
        5: (2048, "sha512"), 6: (4096, "sha1"), 7: (4096, "sha256"), 8: (4096, "sha512"), 9: (8192, "sha1"),
        10: (8192, "sha256"), 11: (8192, "sha512")}
DIGEST_INFO = {"sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
               "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
               "sha512": bytes.fromhex("3051300d060960864801650304020305000440")}
KEYBLOCK_FLAGS = [(0x1, "DEV-off"), (0x2, "DEV-on"), (0x4, "REC-off"), (0x8, "REC-on"), (0x10, "MINIOS-off"),
                  (0x20, "MINIOS-on")]
KERNEL_TYPES = {0: "cros", 1: "bootimg", 2: "multiboot"}


def _sig(raw: bytes, at: int) -> dict[str, int]:
    off, _r0, size, _r1, dsize, _r2 = struct.unpack_from("<6I", raw, at)
    return {"at": at, "offset": off, "size": size, "data_size": dsize}


def parse_keyblock(raw: bytes) -> dict[str, Any] | None:
    if len(raw) < KEYBLOCK_FIXED or raw[:8] != MAGIC:
        return None
    major, minor, ksize = struct.unpack_from("<III", raw, 8)
    if major != 2 or not KEYBLOCK_FIXED <= ksize <= MAX_STRUCT:
        return None
    flags = struct.unpack_from("<I", raw, 72)[0]
    key_off, _r, key_size, _r1, alg, _r2, kver, _r3 = struct.unpack_from("<8I", raw, 80)
    return {"major": major, "minor": minor, "size": ksize, "flags": flags,
            "signature": _sig(raw, 24), "hash": _sig(raw, 48),
            "key": {"offset": key_off, "size": key_size, "algorithm": alg, "version": kver}}


def parse_preamble(raw: bytes) -> dict[str, Any] | None:
    if len(raw) < PREAMBLE_MIN:
        return None
    psize = struct.unpack_from("<I", raw, 0)[0]
    major, minor, kver = struct.unpack_from("<III", raw, 32)
    if major != 2 or not PREAMBLE_MIN <= psize <= MAX_STRUCT:
        return None
    load, boot_addr = struct.unpack_from("<QQ", raw, 48)
    boot_size = struct.unpack_from("<I", raw, 64)[0]
    out = {"size": psize, "major": major, "minor": minor, "kernel_version": kver, "load_address": load,
           "bootloader_address": boot_addr, "bootloader_size": boot_size, "signature": _sig(raw, 8),
           "body": _sig(raw, 72), "vmlinuz_header_address": 0, "vmlinuz_header_size": 0, "flags": 0}
    if minor >= 1 and len(raw) >= 112:
        out["vmlinuz_header_address"], out["vmlinuz_header_size"] = struct.unpack_from("<QI", raw, 96)
    if minor >= 2 and len(raw) >= 116:
        out["flags"] = struct.unpack_from("<I", raw, 112)[0]
    return out


def firmware_preamble(raw: bytes) -> dict[str, Any] | None:
    """The fields of a vboot firmware preamble (``vb2_fw_preamble``: size, signature, version, firmware version, the
    kernel subkey packed key, the firmware body signature, flags), or None when ``raw`` reads as a kernel preamble.
    A kernel preamble has a 64-bit load address where the firmware one has the subkey's offset and size, so it is the
    subkey that tells them apart: it sits inside the preamble, its reserved words are zero and its algorithm is one
    of the vboot algorithms."""
    if len(raw) < 108:
        return None
    key_off, r0, key_size, r1, alg, r2, key_ver, r3 = struct.unpack_from("<8I", raw, 48)
    if r0 or r1 or r2 or r3 or alg not in ALGS or key_off < 56 or key_size < 8:
        return None
    if 48 + key_off + key_size > len(raw) or key_size != 8 + (ALGS[alg][0] // 32) * 8:
        return None
    body = _sig(raw, 80)
    return {"firmware_version": struct.unpack_from("<I", raw, 40)[0], "subkey_algorithm":
            f"RSA{ALGS[alg][0]}-{ALGS[alg][1]}", "subkey_version": key_ver, "firmware_body_size": body["data_size"],
            "preamble_flags": struct.unpack_from("<I", raw, 104)[0]}


def _total(f, offset: int, end: int) -> tuple[dict[str, Any], dict[str, Any]] | None:
    kb = parse_keyblock(read_at(f, offset, KEYBLOCK_FIXED))
    if kb is None or offset + kb["size"] >= end:
        return None
    pre = parse_preamble(read_at(f, offset + kb["size"], 116))
    if pre is None:
        return None
    body = pre["body"]["data_size"]
    if offset + kb["size"] + pre["size"] + body > end or body == 0:
        return None
    return kb, pre


def rsa_verify(key: bytes, alg: int, signature: bytes, digest: bytes) -> bool | None:
    """True/False for an RSA PKCS#1 v1.5 signature under a vboot packed key; None when the key is not usable."""
    if alg not in ALGS or len(key) < 8:
        return None
    bits, hname = ALGS[alg]
    words = struct.unpack_from("<I", key, 0)[0]
    if words * 32 != bits or len(key) < 8 + words * 8 or len(signature) != bits // 8:
        return None
    n = int.from_bytes(key[8:8 + words * 4], "little")
    em = pow(int.from_bytes(signature, "big"), 65537, n).to_bytes(bits // 8, "big")
    tail = DIGEST_INFO[hname] + digest
    want = b"\x00\x01" + b"\xff" * (bits // 8 - 3 - len(tail)) + b"\x00" + tail
    return em == want


def _digest(f, offset: int, length: int, hname: str, ctx: ExtractContext | None) -> bytes:
    h = hashlib.new(hname)
    pos, end = offset, offset + length
    while pos < end:
        if ctx is not None:
            ctx.check()
        chunk = read_at(f, pos, min(1 << 20, end - pos))
        if not chunk:
            raise ValueError("short read")
        h.update(chunk)
        pos += len(chunk)
    return h.digest()


def _checks(f, offset: int, kb: dict[str, Any], pre: dict[str, Any], ctx: ExtractContext) -> dict[str, str]:
    checks: dict[str, str] = {"keyblock_signature": "not checked (root key not in the image)"}
    raw_kb = read_at(f, offset, kb["size"])
    k = kb["key"]
    key = raw_kb[80 + k["offset"]:80 + k["offset"] + k["size"]]
    h = kb["hash"]
    if h["size"] == 64 and h["data_size"] <= len(raw_kb):
        got = raw_kb[48 + h["offset"]:48 + h["offset"] + 64]
        checks["keyblock_hash"] = "verified" if hashlib.sha512(raw_kb[:h["data_size"]]).digest() == got else "MISMATCH"
    if k["algorithm"] not in ALGS:
        checks["preamble_signature"] = checks["body_signature"] = "not checked (unknown key algorithm)"
        return checks
    hname = ALGS[k["algorithm"]][1]
    base = offset + kb["size"]
    for what, sig in (("preamble_signature", pre["signature"]), ("body_signature", pre["body"])):
        rel = 8 if what == "preamble_signature" else 72
        sig_bytes = read_at(f, base + rel + sig["offset"], sig["size"])
        if what == "preamble_signature":
            start, length = base, sig["data_size"]
        else:
            start, length = base + pre["size"], sig["data_size"]
        if length > 0 and (what == "body_signature" or length <= pre["size"]):
            try:
                ok = rsa_verify(key, k["algorithm"], sig_bytes, _digest(f, start, length, hname, ctx))
            except ValueError:
                ok = None
        else:
            ok = None
        checks[what] = "not checked" if ok is None else "verified" if ok else "MISMATCH"
    return checks


def _vmlinuz(header: bytes, kernel: bytes) -> bytes | None:
    """The x86 vmlinuz from its real-mode header and the protected-mode part, when the setup header agrees."""
    if len(header) < 0x210 or header[0x202:0x206] != b"HdrS":
        return None
    setup = (header[0x1F1] or 4) + 1
    if setup * 512 != len(header):
        return None
    syssize = struct.unpack_from("<I", header, 0x1F4)[0] * 16
    if syssize > len(kernel):
        return None
    return header + kernel[:syssize]


class ChromeosKernel(Handler):
    name = "chromeos-kernel"
    fmt = "chromeos-kernel"
    magics = [(0, MAGIC + b"\x02\x00\x00\x00")]
    priority = 60

    def probe(self, f, offset, size):
        r = _total(f, offset, size)
        if r is None:
            return None
        kb, pre = r
        return self.match(offset, kb["size"] + pre["size"] + pre["body"]["data_size"], version=pre["minor"])

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            end = offset + (length if length is not None else src.stat().st_size - offset)
            r = _total(f, offset, end)
            if r is None:
                raise NotThisFormat("not a complete Chrome OS kernel partition")
            kb, pre = r
            body_at = offset + kb["size"] + pre["size"]
            blen = pre["body"]["data_size"]
            info: dict[str, Any] = {
                "keyblock_version": f"{kb['major']}.{kb['minor']}",
                "keyblock_flags": [n for bit, n in KEYBLOCK_FLAGS if kb["flags"] & bit],
                "data_key_algorithm": (f"RSA{ALGS[kb['key']['algorithm']][0]}-{ALGS[kb['key']['algorithm']][1]}"
                                       if kb["key"]["algorithm"] in ALGS else str(kb["key"]["algorithm"])),
                "data_key_version": kb["key"]["version"],
                "preamble_version": f"{pre['major']}.{pre['minor']}", "kernel_version": pre["kernel_version"],
                "body_load_address": f"{pre['load_address']:#x}", "body_size": blen,
                "kernel_type": KERNEL_TYPES.get(pre["flags"] & 3, str(pre["flags"] & 3)),
            }
            raw_kb = read_at(f, offset, kb["size"])
            k = kb["key"]
            key = raw_kb[80 + k["offset"]:80 + k["offset"] + k["size"]]
            if key:
                info["data_key_sha1"] = hashlib.sha1(key).hexdigest()
            copy_region(ctx, f, offset, kb["size"], "keyblock.bin", end)
            copy_region(ctx, f, offset + kb["size"], pre["size"], "preamble.bin", end)
            fw = firmware_preamble(read_at(f, offset + kb["size"], pre["size"]))
            if fw is not None:
                # a firmware verification block (VBLOCK_A/B of a coreboot image): the same keyblock, then a firmware
                # preamble that signs a body kept elsewhere in the flash; nothing of it follows here
                info.update(kind="firmware vblock", **fw)
                for key in ("kernel_version", "body_load_address", "body_size", "kernel_type"):
                    info.pop(key, None)
                info["preamble_version"] = f"{pre['major']}.{pre['minor']}"
                info["checks"] = {"keyblock_signature": "not checked (root key not in the image)",
                                  "body_signature": "not checked (the firmware body is not in this block)"}
                ctx.meta["chromeos_kernel"] = info
                ctx.consumed = kb["size"] + pre["size"]
                return
            self._body(f, body_at, blen, pre, ctx, info, end)
            info["checks"] = _checks(f, offset, kb, pre, ctx)
            for what, res in info["checks"].items():
                if res == "MISMATCH":
                    ctx.warn(f"chromeos kernel: the {what.replace('_', ' ')} does not verify")
            ctx.meta["chromeos_kernel"] = info
            ctx.consumed = kb["size"] + pre["size"] + blen

    @staticmethod
    def _body(f, body_at: int, blen: int, pre: dict[str, Any], ctx: ExtractContext, info: dict[str, Any],
              end: int) -> None:
        bl_off = pre["bootloader_address"] - pre["load_address"]
        bl_size = pre["bootloader_size"]
        if not (bl_off >= CONFIG_SIZE + PARAMS_SIZE and bl_off + bl_size <= blen):
            ctx.warn("chromeos kernel: the body layout does not match the preamble; the body is kept whole")
            copy_region(ctx, f, body_at, blen, "body.bin", end)
            return
        k_end = bl_off - CONFIG_SIZE - PARAMS_SIZE
        copy_region(ctx, f, body_at, k_end, "kernel", end)
        cfg = read_at(f, body_at + k_end, CONFIG_SIZE).split(b"\x00", 1)[0]
        info["cmdline"] = cfg.decode("utf-8", "replace").strip()
        ctx.add_file("config", cfg)
        copy_region(ctx, f, body_at + k_end + CONFIG_SIZE, PARAMS_SIZE, "params.bin", end)
        if bl_size:
            copy_region(ctx, f, body_at + bl_off, bl_size, "bootloader.bin", end)
        hs, ha = pre["vmlinuz_header_size"], pre["vmlinuz_header_address"] - pre["load_address"]
        if hs and 0 <= ha and ha + hs <= blen and hs <= 1 << 20:
            header = read_at(f, body_at + ha, hs)
            copy_region(ctx, f, body_at + ha, hs, "vmlinuz_header.bin", end)
            if k_end <= 256 << 20:
                vm = _vmlinuz(header, read_at(f, body_at, k_end))
                if vm is not None:
                    ctx.add_file("vmlinuz", vm)


HANDLERS = [ChromeosKernel]
