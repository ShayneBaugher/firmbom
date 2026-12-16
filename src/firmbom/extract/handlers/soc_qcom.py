"""Qualcomm secure boot images (``.mbn``, ``.mdt``): the hash segment, the signature, the certificate chain and the
program segments, with every segment hash checked.

Layout, read from public descriptions and checked against the 65 ELF images of the Debian ``firmware-qcom-soc``
package (linux-firmware ``qcom/``; versions 3, 5, 6 and 7 of the header):

* ``qtestsign`` (https://github.com/msm8916-mainline/qtestsign, ``qtestsign/mbn.py`` documents the MBN header
  versions and the hash segment);
* the Linux kernel loader ``drivers/soc/qcom/mdt_loader.c`` (hash segment = the program header whose ``p_flags``
  carry segment type 2 in bits 24-26; ELF header and program headers are hashed as entry 0);
* Qualcomm's public ``mbn_tools`` description of the 40-byte legacy header
  ``{image_id, version, image_src, image_dest_ptr, image_size, code_size, signature_ptr, signature_size,
  cert_chain_ptr, cert_chain_size}``.

ELF form (``qcom-mbn-elf``): a little-endian ELF32/ELF64 with a hash segment. The hash segment holds a header, a
hash table with one digest per program header, an optional signature and an X.509 certificate chain:

* versions 3 and 5: 40-byte header, SHA-256 table (``code_size`` bytes), signature, chain;
* version 6: 168-byte header (the 40 bytes plus a 128-byte extension), SHA-384 table, signature, chain;
* version 7: 40-byte header ``{id, 7, common_metadata, qti_metadata, oem_metadata, hash_table, qti_signature,
  qti_cert_chain, oem_signature, oem_cert_chain}`` (sizes), the blocks following in that order.

Entry 0 of the table is the digest of the ELF header plus program header table, entry ``i`` the digest of segment
``i``'s file bytes, the entry of the hash segment and of empty segments is zero. Every digest that can be computed
(segment bytes inside the file) is compared and the verdict is recorded; a split image (``.mdt`` with the segments in
``.b00``... files) has no segment bytes in the file, so its digests are listed as "not checked (split image)".

Flat form (``qcom-mbn``): the same 40-byte header at offset 0 (SBL, TZ, RPM, aboot images), then code, signature and
certificate chain. Accepted only when ``image_size = code + signature + chain`` and the three pointers follow each
other. Not verified on a real sample (no public flat image was found); the header is the one verified inside the ELF
images.

The signature is a raw RSA or ECDSA value and is only sized and stored. The certificate chain is split into its DER
certificates and each is named by SHA-256, subject and issuer common names (which name the root of trust).
"""

from __future__ import annotations

import hashlib
import struct

from ..base import Handler, NotThisFormat, read_at

ELF_MAGIC = b"\x7fELF"
HASH_SEG_TYPE = 2  # bits 24-26 of p_flags
MAX_PHDRS = 1024
MAX_HASH_SEG = 1 << 20
MAX_CERTS = 16
HDR40 = 40
HDR_V6 = 168
DIGESTS = {20: hashlib.sha1, 32: hashlib.sha256, 48: hashlib.sha384, 64: hashlib.sha512}
DIGEST_NAMES = {20: "sha1", 32: "sha256", 48: "sha384", 64: "sha512"}
FLAT_VERSIONS = (3, 5)
MAX_FLAT_ID = 0x40
OID_CN = b"\x55\x04\x03"
OID_O = b"\x55\x04\x0a"


# ---- ELF ---------------------------------------------------------------------------------------------------------

def read_elf(f, offset: int, size: int):
    """(ehdr+phdr table end, [phdr dicts]) of a little-endian ELF at ``offset``; ``size`` bounds the file."""
    eh = read_at(f, offset, 64)
    if len(eh) < 52 or eh[:4] != ELF_MAGIC or eh[5] != 1 or eh[4] not in (1, 2):
        raise NotThisFormat("not a little-endian ELF")
    if eh[4] == 1:
        phoff, = struct.unpack_from("<I", eh, 28)
        ehsize, phentsize, phnum = struct.unpack_from("<HHH", eh, 40)
        want = 32
    else:
        if len(eh) < 64:
            raise NotThisFormat("short ELF64")
        phoff, = struct.unpack_from("<Q", eh, 32)
        ehsize, phentsize, phnum = struct.unpack_from("<HHH", eh, 52)
        want = 56
    if phentsize != want or not 1 <= phnum <= MAX_PHDRS or phoff < ehsize or phoff + phnum * phentsize > size:
        raise NotThisFormat("ELF program header table")
    raw = read_at(f, offset + phoff, phnum * phentsize)
    if len(raw) != phnum * phentsize:
        raise NotThisFormat("short program header table")
    phdrs = []
    for i in range(phnum):
        if eh[4] == 1:
            t, off, va, pa, fs, ms, fl, al = struct.unpack_from("<8I", raw, i * 32)
        else:
            t, fl, off, va, pa, fs, ms, al = struct.unpack_from("<IIQQQQQQ", raw, i * 56)
        phdrs.append({"type": t, "flags": fl, "offset": off, "vaddr": va, "paddr": pa, "filesz": fs, "memsz": ms})
    return phoff + phnum * phentsize, phdrs


# ---- DER (just enough for a certificate chain) ------------------------------------------------------------------

def _der(data: bytes, pos: int):
    """(tag, content start, content end) of the DER item at ``pos``; ValueError when it does not fit."""
    if pos + 2 > len(data):
        raise ValueError("short")
    tag, ln = data[pos], data[pos + 1]
    start = pos + 2
    if ln & 0x80:
        n = ln & 0x7F
        if not 1 <= n <= 3 or start + n > len(data):
            raise ValueError("length")
        ln = int.from_bytes(data[start:start + n], "big")
        start += n
    if start + ln > len(data):
        raise ValueError("overrun")
    return tag, start, start + ln


def _name_attr(data: bytes, start: int, end: int, oid: bytes) -> str:
    """The first attribute value with ``oid`` inside the Name (a SEQUENCE of SETs) at [start, end)."""
    pos = start
    while pos < end:
        _t, s, e = _der(data, pos)  # SET
        pos = e
        try:
            _t2, s2, e2 = _der(data, s)  # SEQUENCE {oid, value}
            _t3, s3, e3 = _der(data, s2)
            if data[s3:e3] == oid:
                _t4, s4, e4 = _der(data, e3)
                return data[s4:e4].decode("utf-8", "replace")
        except ValueError:
            continue
    return ""


def cert_subjects(cert: bytes) -> tuple[str, str]:
    """(subject CN or O, issuer CN or O) of a DER certificate, "" when unreadable."""
    try:
        _t, s, e = _der(cert, 0)
        _t, ts, te = _der(cert, s)  # tbsCertificate
        pos = ts
        if cert[pos] == 0xA0:  # explicit version
            pos = _der(cert, pos)[2]
        pos = _der(cert, pos)[2]  # serial
        pos = _der(cert, pos)[2]  # signature algorithm
        _t, is_, ie = _der(cert, pos)  # issuer
        pos = _der(cert, ie)[2]  # validity
        _t, ss, se = _der(cert, pos)  # subject
    except (ValueError, IndexError):
        return "", ""

    def name(a, b):
        return _name_attr(cert, a, b, OID_CN) or _name_attr(cert, a, b, OID_O)

    return name(ss, se), name(is_, ie)


def split_chain(blob: bytes) -> list[bytes]:
    """The DER certificates of a chain, in order; stops at the first thing that is not a SEQUENCE."""
    out, pos = [], 0
    while pos + 4 <= len(blob) and len(out) < MAX_CERTS and blob[pos] == 0x30:
        try:
            _t, _s, end = _der(blob, pos)
        except ValueError:
            break
        out.append(blob[pos:end])
        pos = end
    return out


# ---- the MBN header ----------------------------------------------------------------------------------------------

class Mbn:
    """The parsed hash segment (or flat image): where each block lies and what it is."""

    def __init__(self, seg: bytes, flat: bool = False):
        if len(seg) < HDR40:
            raise NotThisFormat("MBN header")
        h = struct.unpack_from("<10I", seg)
        self.version = h[1]
        self.image_id = h[0]
        self.blocks: list[tuple[str, int, int]] = []  # (name, offset in the segment, size)
        if self.version == 7:
            common, qti, oem, table, qsig, qcert, osig, ocert = h[2:10]
            sizes = [("common_metadata", common), ("qti_metadata", qti), ("oem_metadata", oem),
                     ("hash_table", table), ("qti_signature", qsig), ("qti_cert_chain", qcert),
                     ("oem_signature", osig), ("oem_cert_chain", ocert)]
            self.header_len = HDR40
            total = sum(s for _n, s in sizes)
        elif self.version in (3, 5, 6):
            code, sig_ptr, sig, cert_ptr, cert = h[5:10]
            if h[4] != code + sig + cert:
                raise NotThisFormat("MBN image_size is not code + signature + chain")
            sizes = [("code" if flat else "hash_table", code), ("signature", sig), ("cert_chain", cert)]
            self.header_len = HDR_V6 if self.version == 6 else HDR40
            total = h[4]
            self.sig_ptr, self.cert_ptr, self.dest = sig_ptr, cert_ptr, h[3]
            self.code_size = code
        else:
            raise NotThisFormat(f"MBN version {self.version}")
        if self.header_len + total > len(seg):
            raise NotThisFormat("MBN blocks outside the segment")
        pos = self.header_len
        for name, n in sizes:
            if n:
                self.blocks.append((name, pos, n))
            pos += n
        self.end = pos


def _digest_size(table: int, count: int) -> int | None:
    if count and table % count == 0 and table // count in DIGESTS:
        return table // count
    return None


def cert_meta(chain: bytes) -> list[dict]:
    out = []
    for i, c in enumerate(split_chain(chain)):
        subj, issuer = cert_subjects(c)
        out.append({"index": i, "sha256": hashlib.sha256(c).hexdigest(), "subject": subj, "issuer": issuer,
                    "size": len(c), "der": c})
    return out


def emit_blocks(ctx, mbn: Mbn, seg: bytes, prefix: str, extra: dict) -> None:
    """Header, every block and the split certificates of one hash segment / flat image."""
    ctx.add_file(f"{prefix}header.bin", seg[:mbn.header_len], meta={"mbn_version": mbn.version, **extra})
    for name, off, n in mbn.blocks:
        ctx.check()
        data = seg[off:off + n]
        meta = {"mbn_block": name}
        if name.endswith("signature"):
            meta["signature_bytes"] = n
            meta["signature_all_zero"] = not any(data)
        ctx.add_file(f"{prefix}{name}.bin", data, meta=meta)
        if name.endswith("cert_chain"):
            for c in cert_meta(data):
                der = c.pop("der")
                ctx.add_file(f"{prefix}certs/{name}_{c['index']:02d}.der", der, meta={"x509": c})


# ---- ELF form ----------------------------------------------------------------------------------------------------

def find_hash_segment(phdrs: list[dict], size: int) -> int | None:
    for i, p in enumerate(phdrs):
        if (p["flags"] >> 24) & 7 == HASH_SEG_TYPE and HDR40 <= p["filesz"] <= MAX_HASH_SEG \
                and p["offset"] + p["filesz"] <= size:
            return i
    return None


def hash_region(f, algo, pos: int, n: int, ctx=None) -> bytes:
    h = algo()
    f.seek(pos)
    while n > 0:
        if ctx is not None:
            ctx.check()
        buf = f.read(min(1 << 20, n))
        if not buf:
            break
        h.update(buf)
        n -= len(buf)
    return h.digest()


def load_elf_mbn(f, offset: int, size: int):
    """(phdr end, phdrs, hash segment index, segment bytes, Mbn); NotThisFormat when it is not an MBN ELF."""
    end, phdrs = read_elf(f, offset, size)
    hi = find_hash_segment(phdrs, size)
    if hi is None:
        raise NotThisFormat("no hash segment")
    seg = read_at(f, offset + phdrs[hi]["offset"], phdrs[hi]["filesz"])
    mbn = Mbn(seg)
    table = next((b for b in mbn.blocks if b[0] == "hash_table"), None)
    if table is None or _digest_size(table[2], len(phdrs)) is None:
        raise NotThisFormat("hash table does not match the program headers")
    return end, phdrs, hi, seg, mbn


def segment_verdicts(f, offset: int, size: int, end: int, phdrs: list[dict], hi: int, table: bytes, ctx) -> list[str]:
    """One verdict per program header: verified, mismatch, not checked (split image), zero, or a reason."""
    dsize = len(table) // len(phdrs)
    algo = DIGESTS[dsize]
    out = []
    for i, p in enumerate(phdrs):
        want = table[i * dsize:(i + 1) * dsize]
        if i == 0 and i != hi:
            got = hash_region(f, algo, offset, end)
            out.append("verified" if got == want else "mismatch")
        elif i == hi or p["filesz"] == 0:
            out.append("zero" if not any(want) else "unexpected digest")
        elif p["offset"] + p["filesz"] > size:
            out.append("not checked (split image)")
        else:
            got = hash_region(f, algo, offset + p["offset"], p["filesz"], ctx)
            out.append("verified" if got == want else "mismatch")
    return out


class QcomMbnElf(Handler):
    name = "qcom-mbn-elf"
    fmt = "qcom-mbn"
    magics = [(0, ELF_MAGIC)]
    priority = 62

    def probe(self, f, offset, size):
        try:
            end, phdrs, hi, seg, mbn = load_elf_mbn(f, offset, size - offset)
        except NotThisFormat:
            return None
        ext = max([p["offset"] + p["filesz"] for p in phdrs if p["offset"] + p["filesz"] <= size - offset] + [end])
        return self.match(offset, ext, mbn_version=mbn.version)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            size = f.seek(0, 2) - offset
            end, phdrs, hi, seg, mbn = load_elf_mbn(f, offset, size)
            blocks = {n: (o, s) for n, o, s in mbn.blocks}
            to, ts = blocks["hash_table"]
            verdicts = segment_verdicts(f, offset, size, end, phdrs, hi, seg[to:to + ts], ctx)
            self._meta(ctx, mbn, seg, phdrs, verdicts, ts // len(phdrs))
            ctx.add_file("elf_header.bin", read_at(f, offset, end))
            emit_blocks(ctx, mbn, seg, "hash_segment/", {})
            for i, (p, v) in enumerate(zip(phdrs, verdicts)):
                ctx.check()
                if i == hi or p["filesz"] == 0 or p["offset"] + p["filesz"] > size:
                    continue
                f.seek(offset + p["offset"])
                ctx.add_file(f"segments/seg_{i:02d}_{p['vaddr']:08x}.bin", f, length=p["filesz"],
                             meta={"segment_index": i, "vaddr": f"{p['vaddr']:#x}", "memsz": p["memsz"],
                                   "qcom_hash_check": v})
            ctx.consumed = m.length

    @staticmethod
    def _meta(ctx, mbn: Mbn, seg: bytes, phdrs, verdicts, dsize: int) -> None:
        count: dict[str, int] = {}
        for v in verdicts:
            count[v] = count.get(v, 0) + 1
        bad = count.get("mismatch", 0) + count.get("unexpected digest", 0)
        checked = count.get("verified", 0)
        split = count.get("not checked (split image)", 0)
        ctx.meta.update({"qcom_mbn_version": mbn.version, "qcom_digest": DIGEST_NAMES[dsize],
                         "qcom_segments": len(phdrs),
                         "qcom_hash_check": ("mismatch" if bad else "verified" if checked and not split
                                             else "not checked (split image)" if split and not checked
                                             else "partly checked (split image)" if split else "nothing to check")})
        certs, signed = [], False
        for name, off, n in mbn.blocks:
            if name.endswith("signature"):
                signed = signed or any(seg[off:off + n])
            elif name.endswith("cert_chain"):
                certs += cert_meta(seg[off:off + n])
        ctx.meta["qcom_signed"] = signed
        ctx.meta["qcom_certs"] = len(certs)
        if certs:
            ctx.meta["qcom_chain"] = " <- ".join(c["subject"] or c["sha256"][:12] for c in certs)
        if bad:
            ctx.warn(f"qcom-mbn: {bad} program segment(s) do not match their hash table entry (kept)")
        if split:
            ctx.warn(f"qcom-mbn: {split} segment(s) are not in this file (split image: the .bNN files hold them)")


# ---- flat form ---------------------------------------------------------------------------------------------------

class QcomMbnFlat(Handler):
    name = "qcom-mbn"
    fmt = "qcom-mbn"
    magics = [(4, struct.pack("<I", v)) for v in FLAT_VERSIONS]
    carvable = False  # the version word is no magic: only a file that starts with the header is read
    priority = 40

    @staticmethod
    def _parse(f, offset: int, size: int) -> tuple[Mbn, bytes]:
        head = read_at(f, offset, HDR40)
        if len(head) < HDR40:
            raise NotThisFormat("short")
        img_id, ver, src, dest, image_size, code, sig_ptr, sig, cert_ptr, cert = struct.unpack("<10I", head)
        if ver not in FLAT_VERSIONS or img_id > MAX_FLAT_ID or src > 0x10000 or not 0 < code <= image_size:
            raise NotThisFormat("flat MBN header")
        if image_size + HDR40 > size or image_size != code + sig + cert:
            raise NotThisFormat("flat MBN sizes")
        if dest and sig and sig_ptr != (dest + code) & 0xFFFFFFFF:
            raise NotThisFormat("flat MBN signature pointer")
        if sig_ptr and cert and cert_ptr != (sig_ptr + sig) & 0xFFFFFFFF:
            raise NotThisFormat("flat MBN chain pointer")
        seg = read_at(f, offset, HDR40 + image_size)
        if cert and (len(seg) != HDR40 + image_size or seg[HDR40 + code + sig:HDR40 + code + sig + 1] != b"\x30"):
            raise NotThisFormat("flat MBN chain is not DER")
        return Mbn(seg, flat=True), seg

    def probe(self, f, offset, size):
        try:
            mbn, _seg = self._parse(f, offset, size - offset)
        except NotThisFormat:
            return None
        return self.match(offset, mbn.end, mbn_version=mbn.version)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            mbn, seg = self._parse(f, offset, f.seek(0, 2) - offset)
        certs = []
        for name, off, n in mbn.blocks:
            if name == "cert_chain":
                certs = cert_meta(seg[off:off + n])
        signed = any(any(seg[o:o + n]) for nm, o, n in mbn.blocks if nm == "signature")
        ctx.meta.update({"qcom_mbn_version": mbn.version, "qcom_image_id": mbn.image_id, "qcom_certs": len(certs),
                         "qcom_signed": signed,
                         "qcom_hash_check": "not applicable (flat image has no hash table)"})
        emit_blocks(ctx, mbn, seg, "", {"load_address": f"{mbn.dest:#x}"})
        ctx.consumed = mbn.end


HANDLERS = [QcomMbnElf, QcomMbnFlat]
