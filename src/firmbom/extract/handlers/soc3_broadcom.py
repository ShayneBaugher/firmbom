"""Broadcom BCM63xx firmware image tag (``bcm_tag``): xDSL / cable gateways, CFE-flashed images.

Source: the Linux kernel's ``include/linux/bcm963xx_tag.h`` (GPL-2.0; layout only, the code here is original). A 256-byte
header of fixed-width ASCII fields (NUL padded) precedes the flash image: tag version, two company lines (the first is
``Broadcom Corporatio`` in Broadcom's own tool and in OpenWrt), chip id, board id, endianness flag, total length, CFE
address and length, the address of the flash image start (``kernel`` for OpenWrt, ``rootfs`` for stock images), the root
file system length, kernel address and length, an image sequence, an RSA-signature field (unused), vendor text and big-endian
CRC-32 values: header (over the first 236 bytes), image (everything after the tag), rootfs and kernel. Every CRC is
``~zlib.crc32`` (init 0xFFFFFFFF, no output reflection of the final value), as the kernel's ``imagetag`` code computes them.

Layout of the bytes after the tag: an optional CFE of ``cfe_length`` bytes, then kernel and root file system. When the kernel
address equals the flash image start the kernel is first and the root file system follows it (OpenWrt); otherwise the root file
system comes first. ``root_length`` is the root file system's length in both cases, and the rootfs CRC is accepted over the
root file system or, as OpenWrt's tag writer does, over the first ``root_length`` bytes of the image.

Verified on three real OpenWrt 22.03.7 bcm63xx images (BCM6338 and BCM6358 reference boards, a BCM6318 router): header, image,
rootfs and kernel CRCs all hold and the squashfs starts at the kernel length. The stock (root-file-system-first) order and a
non-empty CFE part are placed by the rules above without a sample (not verified on a real sample).
"""

from __future__ import annotations

import struct
import zlib

from ..base import Handler, NotThisFormat, read_at

TAG = 256
SIG = b"Broadcom Corporatio"
FIELDS = (("version", 0, 4), ("sig1", 4, 20), ("sig2", 24, 14), ("chip", 38, 6), ("board", 44, 16), ("big_endian", 60, 2),
          ("total", 62, 10), ("cfe_address", 72, 12), ("cfe_length", 84, 10), ("image_start", 94, 12),
          ("root_length", 106, 10), ("kernel_address", 116, 12), ("kernel_length", 128, 10), ("sequence", 138, 4))
NUMERIC = {"total", "cfe_length", "root_length", "kernel_length", "cfe_address", "image_start", "kernel_address"}
MAX_IMAGE = 256 << 20


def _text(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("ascii")


def parse_tag(t: bytes) -> dict:
    """The decoded tag; NotThisFormat unless every fixed-width field and the header CRC hold."""
    if len(t) < TAG or t[4:4 + len(SIG)] != SIG:
        raise NotThisFormat("tag signature")
    out: dict = {}
    try:
        for name, off, ln in FIELDS:
            raw = t[off:off + ln]
            if raw[-1:] != b"\0":  # fields are NUL terminated inside their width
                raise NotThisFormat(name)
            out[name] = _text(raw)
            if name in NUMERIC:
                out[name] = int(out[name], 10)
    except (UnicodeDecodeError, ValueError) as ex:
        raise NotThisFormat("field text") from ex
    if struct.unpack_from(">I", t, 236)[0] != ~zlib.crc32(t[:236]) & 0xFFFFFFFF:
        raise NotThisFormat("header crc")
    out["extent"] = out["root_length"] + out["kernel_length"] + out["cfe_length"]  # the tag writer's "total" can differ
    if not 0 < out["total"] <= MAX_IMAGE or not 0 < out["extent"] <= MAX_IMAGE:
        raise NotThisFormat("lengths")
    out["image_crc"], out["rootfs_crc"], out["kernel_crc"] = struct.unpack_from(">III", t, 216)
    return out


def layout(tag: dict) -> list[tuple[str, int, int]]:
    """(name, offset after the tag, length) of the parts."""
    parts, pos = [], 0
    if tag["cfe_length"]:
        parts.append(("cfe", 0, tag["cfe_length"]))
        pos = tag["cfe_length"]
    kernel = ("kernel", 0, tag["kernel_length"])
    root = ("rootfs", 0, tag["root_length"])
    first, second = (kernel, root) if tag["kernel_address"] == tag["image_start"] else (root, kernel)
    for name, _o, ln in (first, second):
        if ln:
            parts.append((name, pos, ln))
            pos += ln
    return parts


def _crc(f, ctx, off: int, n: int) -> int:
    crc = 0
    f.seek(off)
    while n > 0:
        ctx.check()
        b = f.read(min(n, 1 << 20))
        if not b:
            break
        crc = zlib.crc32(b, crc)
        n -= len(b)
    return ~crc & 0xFFFFFFFF


class Bcm63xxTag(Handler):
    name = "soc3-bcm63xx-tag"
    fmt = "broadcom-bcm63xx-tag"
    magics = [(4, SIG)]
    priority = 45

    def probe(self, f, offset, size):
        if size - offset <= TAG:  # a bare tag (the extracted tag.bin) must not open again
            return None
        try:
            tag = parse_tag(read_at(f, offset, TAG))
        except NotThisFormat:
            return None
        return self.match(offset, min(size - offset, TAG + tag["extent"]), chip=tag["chip"], board=tag["board"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2) - offset
            tag = parse_tag(read_at(f, offset, TAG))
            ctx.meta.update({f"bcm63xx_{k}": tag[k] for k in ("version", "chip", "board", "sequence", "total", "cfe_length",
                                                              "root_length", "kernel_length")})
            ctx.meta["bcm63xx_big_endian"] = tag["big_endian"] == "1"
            ctx.meta["bcm63xx_header_crc"] = "verified"
            ctx.add_file("tag.bin", read_at(f, offset, TAG))
            body = offset + TAG
            n = min(tag["extent"], max(avail - TAG, 0))
            if n < tag["extent"]:
                ctx.warn(f"bcm63xx tag: the header places {tag['extent']} bytes after it, the file has {n} (truncated)")
            parts = layout(tag)
            for name, off, ln in parts:
                if off + ln <= n:
                    f.seek(body + off)
                    ctx.add_file(f"{name}.bin", f, length=ln)
            if n == tag["extent"]:
                self._crcs(f, ctx, tag, body, parts)
            else:
                ctx.meta["bcm63xx_image_crc"] = "not checked (file truncated)"
            ctx.consumed = TAG + n

    @staticmethod
    def _crcs(f, ctx, tag, body, parts):
        start = tag["cfe_length"]  # the image CRC starts behind the CFE; its length is "total" or the whole rest
        c = _crc(f, ctx, body + start, tag["total"]) if start + tag["total"] <= tag["extent"] else None
        if c != tag["image_crc"]:
            c = _crc(f, ctx, body + start, tag["extent"] - start)
        got = {"image_crc": (c, tag["image_crc"])}
        pos = {name: (off, ln) for name, off, ln in parts}
        if "kernel" in pos:
            got["kernel_crc"] = (_crc(f, ctx, body + pos["kernel"][0], pos["kernel"][1]), tag["kernel_crc"])
        if "rootfs" in pos:
            c = _crc(f, ctx, body + pos["rootfs"][0], pos["rootfs"][1])
            if c != tag["rootfs_crc"]:  # OpenWrt's tag writer checks the first root_length bytes
                c = _crc(f, ctx, body + tag["cfe_length"], tag["root_length"])
            got["rootfs_crc"] = (c, tag["rootfs_crc"])
        for k, (calc, stored) in got.items():
            ok = calc == stored
            ctx.meta[f"bcm63xx_{k}"] = "verified" if ok else "mismatch"
            if not ok:
                ctx.warn(f"bcm63xx tag: {k.replace('_', ' ')} does not match (parts kept)")


HANDLERS = [Bcm63xxTag]
