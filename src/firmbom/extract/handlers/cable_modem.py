"""Cable modem firmware containers (Arris/Motorola/Netgear/Technicolor, Broadcom eCos and Linux modems).

- DOCSIS code file / PKCS#7 envelope: a BER ``ContentInfo`` whose type is signedData (1.2.840.113549.1.7.2) and whose
  encapsulated content is the image (often an indefinite-length constructed OCTET STRING). The content is emitted
  as ``content.bin`` and the signature and certificates are not interpreted (recorded as ``signed``). A signedData
  without encapsulated content (a detached signature, as in APK ``CERT.RSA``) is not matched.
- Broadcom ProgramStore image, 92-byte big-endian header (layout from the public bcm2-utils documentation and the
  Broadcom aeolus ``ProgramStore.h``): u16 signature, u16 control (low byte compression 0 none / 1 LZ / 2 LZO /
  4 NRV2B / 5 LZMA, high byte 1 = split image), u16 major, u16 minor, u32 build time, u32 length (including the
  header), u32 load address, name[48], reserved[8], u32 len1, u32 len2, u16 HCS (CRC-16/CCITT), u16 reserved,
  u32 CRC-32 of the data. The signature is device dependent, so only the signatures listed in ``SIGNATURES`` are
  probed and the rest of the header must make sense (length within the file, printable name, load address).
  Uncompressed payloads are emitted as ``image.bin``; LZMA payloads are decoded (bounded) when the stream parses;
  other compression is reported as unread and the compressed payload is emitted as ``payload.<method>``.
  The header checksum variant is not verified (``hcs_ok`` records whether a common CRC-16/CCITT variant matched).
"""

from __future__ import annotations

import lzma
import struct
import zlib

from ..base import Handler, NotThisFormat, read_at

OID_SIGNED = bytes.fromhex("06092a864886f70d010702")
OID_DATA = bytes.fromhex("06092a864886f70d010701")
MAX_DEPTH = 8
MAX_ENVELOPE = 1 << 30

PS_HDR = 92
SIGNATURES = (0x3350, 0x3345, 0x3349, 0x3355, 0x3352, 0x3340, 0x3346, 0x3347, 0x3348, 0x334D)
COMPRESSION = {0: "none", 1: "lz", 2: "lzo", 4: "nrv2b", 5: "lzma"}
MAX_OUT = 256 << 20


# ------------------------------------------------------------------ BER
def _tlv(data, pos: int, end: int, depth: int = 0):
    """(tag, content_start, content_end, next_pos); indefinite lengths are resolved by walking to their EOC."""
    if depth > MAX_DEPTH or pos + 2 > end:
        raise NotThisFormat("ber truncated")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise NotThisFormat("ber long tag")
    l0 = data[pos + 1]
    p = pos + 2
    if l0 < 0x80:
        n = l0
    elif l0 == 0x80:
        if not tag & 0x20:
            raise NotThisFormat("ber indefinite primitive")
        q = p
        while True:
            if q + 2 > end:
                raise NotThisFormat("ber missing EOC")
            if data[q] == 0 and data[q + 1] == 0:
                return tag, p, q, q + 2
            _, _, _, q = _tlv(data, q, end, depth + 1)
    else:
        k = l0 & 0x7F
        if k > 4 or p + k > end:
            raise NotThisFormat("ber length")
        n = int.from_bytes(data[p:p + k], "big")
        p += k
    if p + n > end:
        raise NotThisFormat("ber length past end")
    return tag, p, p + n, p + n


def _octets(data, pos: int, end: int, depth: int = 0) -> bytes:
    tag, cs, ce, _ = _tlv(data, pos, end, depth)
    if tag == 0x04:
        return bytes(data[cs:ce])
    if tag == 0x24:
        out = bytearray()
        q = cs
        while q < ce:
            out += _octets(data, q, ce, depth + 1)
            _, _, _, q = _tlv(data, q, ce, depth + 1)
        return bytes(out)
    raise NotThisFormat("not an octet string")


def _envelope(data: bytes) -> tuple[int, bytes]:
    """(envelope length, encapsulated content) of a PKCS#7 signedData; raises NotThisFormat."""
    end = len(data)
    tag, cs, ce, total = _tlv(data, 0, end)
    if tag != 0x30 or data[cs:cs + len(OID_SIGNED)] != OID_SIGNED:
        raise NotThisFormat("not signedData")
    p = cs + len(OID_SIGNED)
    t, a, b, _ = _tlv(data, p, ce)  # [0] EXPLICIT SignedData
    if t != 0xA0:
        raise NotThisFormat("no signedData body")
    t, sa, sb, _ = _tlv(data, a, b)
    if t != 0x30:
        raise NotThisFormat("signedData")
    q = sa
    _, _, _, q = _tlv(data, q, sb)  # version
    _, _, _, q = _tlv(data, q, sb)  # digestAlgorithms
    t, ea, eb, _ = _tlv(data, q, sb)  # encapContentInfo
    if t != 0x30 or data[ea:ea + len(OID_DATA)] != OID_DATA:
        raise NotThisFormat("no encapsulated content type")
    q = ea + len(OID_DATA)
    if q >= eb:
        raise NotThisFormat("detached signature")
    t, ca, cb, _ = _tlv(data, q, eb)
    if t != 0xA0:
        raise NotThisFormat("no encapsulated content")
    content = _octets(data, ca, cb)
    if len(content) < 64:
        raise NotThisFormat("tiny content")
    return total, content


class Pkcs7Envelope(Handler):
    name = "pkcs7-envelope"
    magics = [(0, b"\x30\x82"), (0, b"\x30\x80"), (0, b"\x30\x83")]
    is_filesystem = False
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        head = read_at(f, offset, 24)
        if len(head) < 24 or OID_SIGNED not in head[:20]:
            return None
        n = min(size - offset, MAX_ENVELOPE)
        f.seek(offset)
        data = f.read(n)
        try:
            total, content = _envelope(data)
        except (NotThisFormat, IndexError):
            return None
        return self.match(offset, total, content_bytes=len(content))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(offset)
            data = f.read(length if length is not None else MAX_ENVELOPE)
        try:
            _, content = _envelope(data)
        except (IndexError, NotThisFormat) as ex:
            raise NotThisFormat(str(ex)) from None
        ctx.meta.update({"envelope": "pkcs7-signed-data", "signed": True})
        ctx.add_file("content.bin", content)


# ------------------------------------------------------------------ ProgramStore
def _crc16_variants(b: bytes) -> set[int]:
    out = set()
    for init in (0xFFFF, 0x0000):
        crc = init
        for x in b:
            crc ^= x << 8
            for _ in range(8):
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
        out.add(crc)
        out.add(crc ^ 0xFFFF)
    return out


def _parse_ps(hdr: bytes, avail: int):
    if len(hdr) < PS_HDR:
        return None
    sig, ctrl, maj, mnr, tm, length, addr = struct.unpack_from(">HHHHIII", hdr, 0)
    name = hdr[20:68].split(b"\0", 1)[0]
    if sig not in SIGNATURES or (ctrl & 0xFF) not in COMPRESSION or (ctrl >> 8) > 1:
        return None
    if not PS_HDR < length <= avail or addr & 3 or not all(32 <= c < 127 for c in name):
        return None
    return dict(sig=sig, ctrl=ctrl, major=maj, minor=mnr, time=tm, length=length, load=addr,
                name=name.decode("ascii"), len1=struct.unpack_from(">I", hdr, 76)[0],
                len2=struct.unpack_from(">I", hdr, 80)[0], hcs=struct.unpack_from(">H", hdr, 84)[0],
                crc=struct.unpack_from(">I", hdr, 88)[0])


def _lzma_payload(data: bytes, cap: int) -> bytes | None:
    """LZMA data as ProgramStore stores it: props(5) [+ u64 size], then the stream; tried as .lzma then raw."""
    tries = [lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE)]
    if len(data) > 5:
        props = data[0]
        if props < 225:
            lc, rest = props % 9, props // 9
            lp, pb = rest % 5, rest // 5
            dic = max(struct.unpack_from("<I", data, 1)[0], 4096)
            flt = [{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": min(dic, 1 << 26)}]
            tries.append(lambda: lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=flt))
    for mk, body in ((tries[0], data), (tries[-1], data[5:])):
        try:
            d = mk()
            out = d.decompress(body, cap + 1)
        except (lzma.LZMAError, ValueError):
            continue
        # a complete stream: the end marker or the declared size was reached (raw streams carry neither, so
        # for them a clean decode of non-empty data to the end of the input is all there is to check)
        if out and len(out) <= cap and (d.eof or (body is not data and d.needs_input)):
            return out
    return None


class ProgramStore(Handler):
    name = "broadcom-programstore"
    magics = [(0, struct.pack(">H", s)) for s in SIGNATURES]
    is_filesystem = False
    carvable = False
    priority = 55

    def probe(self, f, offset, size):
        info = _parse_ps(read_at(f, offset, PS_HDR), size - offset)
        if info is None:
            return None
        return self.match(offset, info["length"], name=info["name"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            hdr = read_at(f, offset, PS_HDR)
            info = _parse_ps(hdr, length if length is not None else src.stat().st_size - offset)
            if info is None:
                raise NotThisFormat("programstore header")
            comp = COMPRESSION[info["ctrl"] & 0xFF]
            data = read_at(f, offset + PS_HDR, info["length"] - PS_HDR)
        crc_ok = (zlib.crc32(data) & 0xFFFFFFFF) == info["crc"]
        ctx.meta.update({"format": "broadcom-programstore", "vendor_signature": hex(info["sig"]),
                         "image_name": info["name"], "version": f"{info['major']}.{info['minor']}",
                         "build_time": info["time"], "load_address": hex(info["load"]), "compression": comp,
                         "split_image": bool(info["ctrl"] >> 8), "hcs_ok": info["hcs"] in _crc16_variants(hdr[:84]),
                         "data_crc_ok": crc_ok})
        if not crc_ok:
            ctx.warn("programstore data CRC-32 mismatch")
        if comp == "none":
            ctx.add_file("image.bin", data)
        elif comp == "lzma":
            out = _lzma_payload(data, min(MAX_OUT, ctx.budget_bytes))
            if out is None:
                ctx.warn("programstore LZMA payload not decodable; emitted compressed")
                ctx.add_file("payload.lzma", data)
            else:
                ctx.add_file("image.bin", out)
        else:
            ctx.warn(f"programstore compression {comp} is not decoded; payload emitted compressed")
            ctx.add_file(f"payload.{comp}", data, meta={"unread": f"programstore {comp}"})


HANDLERS = [Pkcs7Envelope, ProgramStore]
