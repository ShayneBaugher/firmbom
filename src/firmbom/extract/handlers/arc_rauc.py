"""RAUC bundles (``.raucb``, plain and verity formats): a squashfs payload, then a CMS signature, then the signature
size.

Layout (RAUC documentation, "Bundle format"; ``rauc info`` shows the same): payload (a squashfs image, followed in the
verity format by the dm-verity hash tree), then a DER ``ContentInfo`` / CMS signature, then 8 bytes big-endian: the
signature's size. ``manifest.raucm`` and the slot images are members of the squashfs.

The squashfs reader alone leaves the signature as an unexplained gap. This handler splits the file: the payload is
emitted as ``<name>.squashfs`` (the engine opens it, manifest and slot images included) and the CMS signature as
``<name>.p7s`` (DER, not verified here: firmbom holds no keyring). Crypt-format bundles (encrypted payload) do not start
with a squashfs and are not recognised.
"""

from __future__ import annotations

import io
import re
import struct

from ..base import ExtractContext, Handler, Match, Window, read_at

SIGNED_DATA_OID = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
MAX_SIG = 1 << 20


def _name(m: Match) -> str:
    name = (m.info.get("src_name") or "bundle").rsplit("/", 1)[-1]
    return re.sub(r"\.(raucb|bundle)$", "", name, flags=re.I) or "bundle"


class RaucBundle(Handler):
    name = "rauc_bundle"
    fmt = "rauc-bundle"
    uses_source_name = True
    carvable = False
    magics = [(0, b"hsqs")]
    priority = 65

    def probe(self, f, offset, size):
        if offset != 0 or size < 4096 + 16:
            return None
        sb = read_at(f, 0, 96)
        if len(sb) < 96 or struct.unpack_from("<H", sb, 28)[0] != 4:  # squashfs major version 4
            return None
        used = struct.unpack_from("<Q", sb, 40)[0]
        sig_len = struct.unpack(">Q", read_at(f, size - 8, 8))[0]
        if not 32 <= sig_len <= MAX_SIG or sig_len + 8 >= size:
            return None
        payload = size - 8 - sig_len
        if used > payload:
            return None
        der = read_at(f, payload, 32)
        if der[:1] != b"\x30" or der[1] not in (0x80, 0x81, 0x82, 0x83, 0x84) or SIGNED_DATA_OID not in der:
            return None
        return self.match(0, size, payload=payload, sig_len=sig_len, squashfs_bytes_used=used)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        base = _name(m)
        payload, sig_len = m.info["payload"], m.info["sig_len"]
        with open(src, "rb") as f:
            ctx.add_file(f"{base}.squashfs", io.BufferedReader(Window(f, offset, payload), 1 << 16))
            f.seek(offset + payload)
            ctx.add_file(f"{base}.p7s", f.read(sig_len))
        ctx.meta["rauc_payload_bytes"] = payload
        ctx.meta["rauc_signature_bytes"] = sig_len
        if m.info["squashfs_bytes_used"] < payload:
            ctx.meta["rauc_trailing_payload_bytes"] = payload - m.info["squashfs_bytes_used"]  # verity tree / padding
        ctx.meta["rauc_signature_verified"] = False  # no keyring
        ctx.consumed = length


HANDLERS = [RaucBundle]
