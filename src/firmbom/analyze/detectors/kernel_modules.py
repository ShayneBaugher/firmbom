"""Linux kernel module signatures (``CONFIG_MODULE_SIG``).

A signed module ends with the PKCS#7 signature, a 12-byte ``struct module_signature`` {u8 algo, u8 hash,
u8 id_type (2 = PKCS#7), u8 signer_len, u8 key_id_len, u8 pad[3], __be32 sig_len} and the marker
"~Module signature appended~\\n". The signer is named in the PKCS#7 SignerInfo (issuer of the signing key,
which the kernel build generates or the vendor supplies); the digest algorithm is the SignerInfo's.

The counts of signed and unsigned modules, the signers and digest algorithms are attached to the kernel
component: unsigned modules on an image whose other modules are signed, or a SHA-1 digest, are findings.
"""

from __future__ import annotations

from ...model import ORIGIN_OSS, Candidate, Evidence
from ._util import item

MARKER = b"~Module signature appended~\n"
TAIL = 64 << 10
MAX_MODULE = 64 << 20
DIGESTS = {bytes.fromhex("2b0e03021a"): "SHA-1", bytes.fromhex("608648016503040201"): "SHA-256",
           bytes.fromhex("608648016503040202"): "SHA-384", bytes.fromhex("608648016503040203"): "SHA-512",
           bytes.fromhex("608648016503040204"): "SHA-224", bytes.fromhex("608648016503040208"): "SHA3-256",
           bytes.fromhex("60864801650304020a"): "SHA3-512", bytes.fromhex("2a811ccf55018311"): "SM3"}
_CN, _O = bytes.fromhex("550403"), bytes.fromhex("55040a")


def _tlv(b: bytes, i: int) -> tuple[int, int, int] | None:
    """(tag, content start, content end) of the DER element at i."""
    if i + 2 > len(b):
        return None
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4 or i + k > len(b):
            return None
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    if i + n > len(b):
        return None
    return tag, i, i + n


def _children(b: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, i = [], start
    while i < end:
        t = _tlv(b, i)
        if t is None or t[2] > end:
            break
        out.append(t)
        i = t[2]
    return out


def _name(b: bytes, start: int, end: int) -> str:
    """CN (else O) of an X.501 Name."""
    found = {}
    for _, s, e in _children(b, start, end):  # RDN sets
        for _, s2, e2 in _children(b, s, e):  # AttributeTypeAndValue
            kids = _children(b, s2, e2)
            if len(kids) == 2 and kids[0][0] == 0x06:
                oid = b[kids[0][1]:kids[0][2]]
                if oid in (_CN, _O):
                    found[oid] = b[kids[1][1]:kids[1][2]].decode("utf-8", "replace")
    return found.get(_CN) or found.get(_O) or ""


def pkcs7_signer(der: bytes) -> tuple[str, str] | None:
    """(issuer of the first SignerInfo, its digest algorithm) of a PKCS#7 SignedData."""
    ci = _tlv(der, 0)
    if ci is None or ci[0] != 0x30:
        return None
    kids = _children(der, ci[1], ci[2])
    if len(kids) < 2 or kids[1][0] != 0xA0:
        return None
    sd = _tlv(der, kids[1][1])
    if sd is None or sd[0] != 0x30:
        return None
    parts = _children(der, sd[1], sd[2])
    sis = next((p for p in reversed(parts) if p[0] == 0x31), None)
    if sis is None:
        return None
    si = _children(der, sis[1], sis[2])
    if not si:
        return None
    fields = _children(der, si[0][1], si[0][2])
    if len(fields) < 3:
        return None
    issuer = ""
    sid = fields[1]
    if sid[0] == 0x30:
        ias = _children(der, sid[1], sid[2])
        if ias and ias[0][0] == 0x30:
            issuer = _name(der, ias[0][1], ias[0][2])
    alg = _children(der, fields[2][1], fields[2][2])
    digest = DIGESTS.get(der[alg[0][1]:alg[0][2]], "other") if alg and alg[0][0] == 0x06 else "other"
    return issuer, digest


def module_signature(tail: bytes) -> dict | None:
    """Signature facts of a module whose last bytes are ``tail``; None when it is not signed."""
    if not tail.endswith(MARKER) or len(tail) < len(MARKER) + 12:
        return None
    ms = tail[-len(MARKER) - 12:-len(MARKER)]
    id_type, sig_len = ms[2], int.from_bytes(ms[8:12], "big")
    sig = tail[-len(MARKER) - 12 - sig_len:-len(MARKER) - 12] if sig_len <= len(tail) - len(MARKER) - 12 else b""
    info = {"id_type": id_type}
    if id_type == 2 and sig:
        s = pkcs7_signer(sig)
        if s:
            info["signer"], info["digest"] = s
    return info


def detect_kernel_modules(view, facts) -> list[Candidate]:
    signed: list[str] = []
    unsigned: list[str] = []
    signers: dict[str, int] = {}
    digests: dict[str, int] = {}
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf" or not any(n.path.endswith(".ko") or ".ko." in n.path.rsplit("/", 1)[-1]
                                            for n in nodes):
                continue
            size = node.size or 0
            if not 64 < size <= MAX_MODULE:
                continue
            try:
                data = view.read(node, size)
            except OSError:
                continue
            info = module_signature(data[-TAIL:])
            if info is None:
                unsigned.append(node.path)
                continue
            signed.append(node.path)
            if info.get("signer"):
                signers[info["signer"]] = signers.get(info["signer"], 0) + 1
            if info.get("digest"):
                digests[info["digest"]] = digests.get(info["digest"], 0) + 1
    if not signed and not unsigned:
        return []
    props = {"firmbom:kernel_module_signed": str(len(signed)), "firmbom:kernel_module_unsigned": str(len(unsigned))}
    if signers:
        props["firmbom:kernel_module_signers"] = ", ".join(f"{k} ({v})" for k, v in sorted(signers.items()))
    if digests:
        props["firmbom:kernel_module_sig_digests"] = ", ".join(f"{k} ({v})" for k, v in sorted(digests.items()))
    weak = []
    if signed and unsigned:
        weak.append(f"{len(unsigned)} unsigned module(s) alongside signed ones")
    if "SHA-1" in digests:
        weak.append("SHA-1 module signatures")
    if weak:
        props["firmbom:kernel_module_sig_findings"] = "; ".join(weak)
    where = (signed or unsigned)[0]
    return [Candidate(
        name="linux_kernel", version=None, type="operating-system", supplier="Linux kernel community",
        origin=ORIGIN_OSS, licenses=["GPL-2.0-only"], purl_type="generic", cpe="linux:linux_kernel",
        files=[], group_key="sig:linux_kernel", owns_files=False, properties=props,
        evidence=[Evidence("kernel:module-signatures", f"{len(signed)} signed / {len(unsigned)} unsigned modules",
                           where, props.get("firmbom:kernel_module_signers", "")[:200], 0.8)])]


DETECTORS = [detect_kernel_modules]
