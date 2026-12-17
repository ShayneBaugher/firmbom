"""UEFI authenticated firmware images: the payload of a Firmware Management Protocol (FMP) capsule that carries a
signature in front of the firmware (the update images of fwupd/LVFS cab files for system firmware, Intel ME/CSME,
embedded controllers, ...).

Layout: UEFI specification, "Firmware Management Protocol", ``EFI_FIRMWARE_IMAGE_AUTHENTICATION`` and
``WIN_CERTIFICATE_UEFI_GUID`` (https://uefi.org/specifications; EDK2 ``MdePkg/Include/Guid/WinCertificate.h`` and
``FmpAuthenticationLib``), little-endian:

    u64 MonotonicCount
    u32 dwLength   u16 wRevision (0x0200)   u16 wCertificateType (0x0EF1, EFI_CERT_TYPE_PKCS7_GUID)   (WIN_CERTIFICATE)
    GUID CertType  4AAFD29D-68DF-49EE-8AA9-347D375665A7
    CertData       a DER PKCS#7 SignedData, dwLength - 24 bytes
    then the firmware image, to the end

The signed data is ``signature.p7s``, the firmware ``payload.bin`` (a vendor image the engine then identifies on its
own). The signature is not verified (the trusted certificate is in the platform's key database, not in the image).
"""

from __future__ import annotations

import io
import struct

from ..base import ExtractContext, Handler, NotThisFormat, Window, read_at

CERT_GUID = bytes.fromhex("9dd2af4adf68ee498aa9347d375665a7")  # 4AAFD29D-68DF-49EE-8AA9-347D375665A7 as stored
HEADER = 8 + 24  # the count, then WIN_CERTIFICATE_UEFI_GUID up to its CertData
MAX_CERT = 1 << 20
SIGNED_DATA_OID = bytes.fromhex("06092a864886f70d010702")  # 1.2.840.113549.1.7.2


def _der_length(buf: bytes) -> int | None:
    """Length of the DER element that starts ``buf`` (a SEQUENCE with a definite length), or None."""
    if len(buf) < 4 or buf[0] != 0x30:
        return None
    first = buf[1]
    if first < 0x80:
        return 2 + first
    n = first & 0x7F
    if not 1 <= n <= 4 or len(buf) < 2 + n:
        return None
    return 2 + n + int.from_bytes(buf[2:2 + n], "big")


def _parse(f, offset: int, end: int):
    head = read_at(f, offset, HEADER + 8)
    if len(head) < HEADER + 8 or head[16:32] != CERT_GUID:
        return None
    dw_length, revision, kind = struct.unpack_from("<IHH", head, 8)
    if revision != 0x0200 or kind != 0x0EF1 or not HEADER - 8 < dw_length <= MAX_CERT:
        return None
    cert_len = dw_length - (HEADER - 8)
    if offset + 8 + dw_length >= end:
        return None
    # the signature is one DER SEQUENCE and fills CertData (a trailing pad of a few bytes is tolerated)
    der = _der_length(head[HEADER:HEADER + 8])
    if der is None or der > cert_len or cert_len - der > 8:
        return None
    hl = 2 if head[HEADER + 1] < 0x80 else 2 + (head[HEADER + 1] & 0x7F)
    if read_at(f, offset + HEADER + hl, len(SIGNED_DATA_OID)) != SIGNED_DATA_OID:
        return None  # PKCS#7 ContentInfo: the sequence starts with the signedData object identifier
    return dw_length, cert_len, der


class FmpAuthImage(Handler):
    name = "fmp-auth-image"
    fmt = "fmp-auth-image"
    magics = [(12, b"\x00\x02\xf1\x0e" + CERT_GUID)]
    priority = 45

    def probe(self, f, offset, size):
        got = _parse(f, offset, size)
        if got is None:
            return None
        return self.match(offset, size - offset, certificate_bytes=got[1], payload_bytes=size - offset - 8 - got[0])

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            got = _parse(f, offset, end)
            if got is None:
                raise NotThisFormat("not an authenticated firmware image")
            dw_length, _cert_len, der = got
            count = struct.unpack("<Q", read_at(f, offset, 8))[0]
            sig = read_at(f, offset + HEADER, der)
            body_at = offset + 8 + dw_length
            ctx.meta.update(monotonic_count=count, signature_bytes=der, payload_bytes=end - body_at,
                            signature="PKCS#7 SignedData, not verified (the trusted certificate is not in the image)")
            ctx.add_file("signature.p7s", sig)
            ctx.add_file("payload.bin", io.BufferedReader(Window(f, body_at, end - body_at), 1 << 16))
            ctx.consumed = end - offset


HANDLERS = [FmpAuthImage]
