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

from ..base import ExtractContext, Handler, Match, NotThisFormat, Window, read_at
from .and_avb import hashtree
from .cable_modem import _envelope

BLOCK = 4096
SIGNED_DATA_OID = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
MAX_SIG = 1 << 20


def _name(m: Match) -> str:
    name = (m.info.get("src_name") or "bundle").rsplit("/", 1)[-1]
    return re.sub(r"\.(raucb|bundle)$", "", name, flags=re.I) or "bundle"


def _manifest_verity(sig: bytes) -> dict[str, str] | None:
    """``verity-hash`` / ``verity-salt`` / ``verity-size`` of the manifest the CMS signature carries (``[bundle]``)."""
    try:
        _, content = _envelope(sig)
        text = content.decode("utf-8")
    except (NotThisFormat, IndexError, UnicodeDecodeError):
        return None
    keys: dict[str, str] = {}
    in_bundle = False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            in_bundle = line == "[bundle]"
        elif in_bundle and "=" in line:
            k, _, v = line.partition("=")
            keys[k.strip()] = v.strip()
    return keys if keys.get("verity-hash") else None


def _verity(f, offset: int, payload: int, used: int, sig: bytes, ctx: ExtractContext) -> dict[str, object] | None:
    """Re-compute the dm-verity tree (sha256, 4 KiB blocks, salt prepended, as RAUC writes it) over the payload."""
    keys = _manifest_verity(sig)
    if keys is None:
        return None
    out: dict[str, object] = {"root_hash": keys["verity-hash"], "salt": keys.get("verity-salt", "")}
    try:
        tree_bytes = int(keys.get("verity-size", ""))
        salt = bytes.fromhex(keys.get("verity-salt", ""))
        want = bytes.fromhex(keys["verity-hash"])
    except ValueError:
        out["hash_tree"] = "manifest values unreadable"
        return out
    out["tree_bytes"] = tree_bytes
    data_len = payload - tree_bytes
    if tree_bytes <= 0 or tree_bytes % BLOCK or data_len < used or data_len <= 0 or data_len % BLOCK or len(want) != 32:
        out["hash_tree"] = "layout inconsistent with the payload size"
        return out
    try:
        root, tree = hashtree(f, offset, data_len, "sha256", salt, BLOCK, BLOCK, ctx)
        if len(tree) != tree_bytes:
            out["hash_tree"] = f"layout inconsistent: the tree over the data is {len(tree)} bytes"
            return out
        f.seek(offset + data_len)
        stored = f.read(tree_bytes)
    except (OSError, NotThisFormat):
        out["hash_tree"] = "not checked"
        return out
    if root != want:
        out["hash_tree"] = "root hash differs from the manifest"
    elif stored != tree:
        out["hash_tree"] = "root hash matches; stored tree differs"
    else:
        out["hash_tree"] = "verified"
    return out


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
            f.seek(offset + payload)
            sig = f.read(sig_len)
            data_len = payload
            verity = _verity(f, offset, payload, m.info["squashfs_bytes_used"], sig, ctx)
            if verity:
                ctx.meta["rauc_verity"] = verity
                if verity["hash_tree"] == "verified":
                    data_len = payload - verity["tree_bytes"]  # the tree is accounted for, not a payload member
                else:
                    ctx.warn("rauc: dm-verity hash tree does not match the signed manifest: " + verity["hash_tree"])
            ctx.add_file(f"{base}.squashfs", io.BufferedReader(Window(f, offset, data_len), 1 << 16))
            ctx.add_file(f"{base}.p7s", sig)
        ctx.meta["rauc_payload_bytes"] = payload
        ctx.meta["rauc_signature_bytes"] = sig_len
        if m.info["squashfs_bytes_used"] < data_len:
            ctx.meta["rauc_trailing_payload_bytes"] = data_len - m.info["squashfs_bytes_used"]  # verity tree / padding
        ctx.meta["rauc_signature_verified"] = False  # no keyring
        ctx.consumed = length


HANDLERS = [RaucBundle]
