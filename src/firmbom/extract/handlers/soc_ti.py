"""Texas Instruments boot images: K3 (AM6x, J7 / TDA4 family) X.509 boot certificates with the image behind them, and
the Davinci / OMAP-L1x AIS boot stream.

Sources (public): U-Boot ``tools/binman/btool/openssl.py`` and ``etype/ti_secure_rom.py`` (v2025.01, the templates the
tools use to make ``tiboot3.bin`` and ``sysfw`` certificates, OID arc 1.3.6.1.4.1.294.1.x), U-Boot ``tools/aisimage.c`` and
``aisimage.h`` (AIS command table). The fixtures were built from those templates with ``openssl req -x509``; no
TI-released image was available, so the K3 reader is **not verified on a real TI image**.

K3 (``ti-k3-boot``): a DER X.509 certificate at offset 0, then the image it describes. TI's extensions are read:
``.1`` boot sequence (certificate type, boot core, boot core options, destination address, image size), ``.2`` image
integrity (hash OID, hash), ``.3`` software revision, ``.4`` encryption, ``.8`` debug, ``.9`` extended boot info
(combined images), ``.34`` / ``.35`` / ``.37`` system firmware integrity, load and firewall records. The hash named in
the certificate is recomputed over ``image size`` bytes behind it, the certificate's own RSA signature (PKCS#1 v1.5
with SHA-256/384/512) is checked against the public key it carries (self-signed: that proves it is consistent, not that
the key is the one in the device fuses; ``ti_pubkey_sha256`` is reported for comparison), and the subject and issuer are
named. Combined images (extension .9) are saved as certificate plus payload, the nested certificates they carry are not
split.

AIS (``ti-ais``): ``TIPA`` magic and a stream of 32-bit little-endian commands (section load, CRC enable / disable /
validate, jump, jump and close, fill, boot table, function execute, sequential read) up to the jump-and-close that
ends it. Section loads are extracted with their load address; the command list and entry point are recorded. The AIS CRC
values are not recomputed (the algorithm is not in the sources used).
"""

from __future__ import annotations

import hashlib
import struct

from ..base import Handler, NotThisFormat, read_at
from .soc_util import der_children, der_item, der_oid, rsa_pkcs1_verify

TI_ARC = "1.3.6.1.4.1.294.1."
HASH_OIDS = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
SIG_OIDS = {"1.2.840.113549.1.1.11": "sha256", "1.2.840.113549.1.1.12": "sha384", "1.2.840.113549.1.1.13": "sha512"}
EXT_NAMES = {"1": "boot sequence", "2": "image integrity", "3": "software revision", "4": "encryption", "8": "debug",
             "9": "extended boot info", "34": "system firmware integrity", "35": "system firmware load", "37": "firewall"}
MAX_CERT = 1 << 16
MAX_IMAGE = 1 << 28


def _int(data: bytes, item: tuple[int, int, int]) -> int:
    if item[0] != 0x02:
        raise ValueError("not an INTEGER")
    return int.from_bytes(data[item[1]:item[2]], "big", signed=True)


def _seq_of(data: bytes, octet: tuple[int, int, int]) -> list[tuple[int, int, int]]:
    """The children of the SEQUENCE that an extension's OCTET STRING wraps."""
    tag, s, e = der_item(data, octet[1])
    if tag != 0x30:
        raise ValueError("not a SEQUENCE")
    return der_children(data, s, e)


class K3Cert:
    """A parsed TI boot certificate."""

    def __init__(self, data: bytes):
        self.data = data
        try:
            self._parse()
        except (ValueError, IndexError, struct.error) as exc:
            raise NotThisFormat(f"certificate: {exc}") from exc

    def _parse(self) -> None:
        d = self.data
        tag, s, e = der_item(d, 0)
        if tag != 0x30:
            raise ValueError("outer")
        self.length = e
        parts = der_children(d, s, e, 3)
        if len(parts) != 3 or parts[0][0] != 0x30 or parts[1][0] != 0x30 or parts[2][0] != 0x03:
            raise ValueError("certificate layout")
        tbs_start = s
        tbs_s, tbs_e = parts[0][1], parts[0][2]
        self.tbs = d[tbs_start:tbs_e]
        kids = der_children(d, tbs_s, tbs_e)
        i = 0
        if kids[i][0] == 0xA0:
            i += 1
        if len(kids) < i + 6:
            raise ValueError("tbs too short")
        self.issuer = d[kids[i + 2][1]:kids[i + 2][2]]
        self.subject = d[kids[i + 4][1]:kids[i + 4][2]]
        self.cn = self._cn(kids[i + 4])
        self.n, self.e = self._pubkey(kids[i + 5])
        ext = next((k for k in kids[i + 6:] if k[0] == 0xA3), None)
        self.exts: dict[str, tuple[int, int, int]] = {}
        if ext is not None:
            _t, es, ee = der_item(d, ext[1])
            for ts, tss, tse in der_children(d, es, ee, 64):
                if ts != 0x30:
                    continue
                inner = der_children(d, tss, tse, 4)
                if not inner or inner[0][0] != 0x06:
                    continue
                oid = der_oid(d[inner[0][1]:inner[0][2]])
                octet = inner[-1]
                if oid.startswith(TI_ARC) and octet[0] == 0x04:
                    self.exts[oid[len(TI_ARC):]] = octet
        if not self.exts:
            raise ValueError("no TI extension")
        alg = der_children(d, parts[1][1], parts[1][2], 2)[0]
        self.sig_algo = SIG_OIDS.get(der_oid(d[alg[1]:alg[2]]), "")
        self.sig = d[parts[2][1] + 1:parts[2][2]]

    def _cn(self, item) -> str:
        d = self.data
        try:
            for _t, s, e in der_children(d, item[1], item[2]):
                for _t2, s2, e2 in der_children(d, s, e):
                    kv = der_children(d, s2, e2, 2)
                    if der_oid(d[kv[0][1]:kv[0][2]]) == "2.5.4.3":
                        return d[kv[1][1]:kv[1][2]].decode("utf-8", "replace")
        except ValueError:
            pass
        return ""

    def _pubkey(self, item) -> tuple[bytes, bytes]:
        d = self.data
        _alg, bits = der_children(d, item[1], item[2], 2)
        if bits[0] != 0x03:
            raise ValueError("public key")
        tag, s, e = der_item(d, bits[1] + 1)
        if tag != 0x30:
            raise ValueError("public key sequence")
        ni, ei = der_children(d, s, e, 2)
        return d[ni[1]:ni[2]].lstrip(b"\0"), d[ei[1]:ei[2]].lstrip(b"\0")

    def ext_ints(self, key: str) -> list:
        """Values of the SEQUENCE in extension ``key``: integers as int, octet strings as bytes, OIDs as text."""
        out: list = []
        for it in _seq_of(self.data, self.exts[key]):
            raw = self.data[it[1]:it[2]]
            out.append(int.from_bytes(raw, "big", signed=True) if it[0] == 0x02 else
                       der_oid(raw) if it[0] == 0x06 else raw)
        return out


class TiK3(Handler):
    name = "ti-k3-boot"
    fmt = "ti-k3-boot"
    magics = [(0, b"\x30\x82")]
    carvable = False
    priority = 54

    @staticmethod
    def _cert(f, offset: int, size: int) -> K3Cert:
        head = read_at(f, offset, 4)
        if len(head) < 4 or head[:2] != b"\x30\x82":
            raise NotThisFormat("DER")
        total = 4 + struct.unpack(">H", head[2:4])[0]
        if total > MAX_CERT or total > size - offset:
            raise NotThisFormat("certificate size")
        return K3Cert(read_at(f, offset, total))

    @staticmethod
    def _image(c: K3Cert) -> tuple[int | None, str, bytes | None]:
        """(image size, hash algorithm, hash) named by the certificate."""
        try:
            if "1" in c.exts and "2" in c.exts:
                size = c.ext_ints("1")[4]
                oid, digest = c.ext_ints("2")[:2]
            elif "34" in c.exts:
                oid, digest, size = c.ext_ints("34")[:3]
            else:
                return None, "", None
        except (ValueError, IndexError):
            return None, "", None
        if not isinstance(size, int) or not 0 <= size <= MAX_IMAGE or not isinstance(digest, bytes):
            return None, "", None
        return size, HASH_OIDS.get(oid, ""), digest

    def probe(self, f, offset, size):
        try:
            c = self._cert(f, offset, size)
        except NotThisFormat:
            return None
        if size - offset <= c.length:  # a bare certificate (the extracted certificate.der) is not opened again
            return None
        n, _a, _d = self._image(c)
        return self.match(offset, min(c.length + (n or 0), size - offset))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2) - offset
            c = self._cert(f, offset, offset + avail)
            n, algo, digest = self._image(c)
            meta = {"ti_extensions": ", ".join(EXT_NAMES.get(k, k) for k in sorted(c.exts, key=int)),
                    "ti_subject": c.cn, "ti_self_signed": c.issuer == c.subject,
                    "ti_pubkey_sha256": hashlib.sha256(c.n + c.e).hexdigest()}
            self._describe(c, meta)
            meta["ti_signature"] = self._signature(c)
            if "4" in c.exts:
                meta["ti_encrypted"] = True
                ctx.warn("ti-k3-boot: the certificate has an encryption extension; the image behind it is not readable")
            ctx.add_file("certificate.der", c.data, meta={"x509_subject": c.cn})
            end = c.length
            if n is not None:
                have = max(0, min(n, avail - c.length))
                if have:
                    f.seek(offset + c.length)
                    h = hashlib.new(algo) if algo else None
                    ctx.add_file("image.bin", f, length=have, meta={"load_address": meta.get("ti_dest_address", "")})
                    f.seek(offset + c.length)
                    left = have
                    while h is not None and left > 0:
                        ctx.check()
                        buf = f.read(min(1 << 20, left))
                        if not buf:
                            break
                        h.update(buf)
                        left -= len(buf)
                    if h is None:
                        meta["ti_image_hash"] = "not checked (hash algorithm not known)"
                    elif have < n:
                        meta["ti_image_hash"] = "not checked (file truncated)"
                    else:
                        ok = h.digest() == digest
                        meta["ti_image_hash"] = f"{algo} verified" if ok else f"{algo} mismatch"
                        if not ok:
                            ctx.warn("ti-k3-boot: the hash in the certificate does not match the image behind it (kept)")
                    end += have
                if have < n:
                    ctx.warn(f"ti-k3-boot: the certificate names {n} image bytes, the file has {have} (truncated)")
            else:
                rest = avail - c.length
                if rest > 0:
                    f.seek(offset + c.length)
                    ctx.add_file("payload.bin", f, length=rest)
                    end += rest
                meta["ti_image_hash"] = "not checked (the certificate names no image size)"
            ctx.meta.update(meta)
            ctx.consumed = end

    @staticmethod
    def _describe(c: K3Cert, meta: dict) -> None:
        try:
            if "1" in c.exts:
                ctype, core, opts, dest, _size = c.ext_ints("1")[:5]
                meta.update({"ti_cert_type": ctype, "ti_boot_core": core, "ti_boot_core_opts": opts,
                             "ti_dest_address": "0x" + dest.hex().lstrip("0") if isinstance(dest, bytes) and dest.strip(b"\0") else "0x0"})
            if "3" in c.exts:
                meta["ti_sw_revision"] = c.ext_ints("3")[0]
            if "35" in c.exts:
                dest, auth = c.ext_ints("35")[:2]
                meta["ti_load_address"] = "0x" + dest.hex() if isinstance(dest, bytes) else ""
                meta["ti_auth_in_place"] = auth
            if "37" in c.exts:
                meta["ti_firewall_regions"] = c.ext_ints("37")[0]
        except (ValueError, IndexError, TypeError):
            meta["ti_extension_note"] = "an extension did not have the expected fields"

    @staticmethod
    def _signature(c: K3Cert) -> str:
        if not c.sig_algo:
            return "not checked (signature algorithm not supported)"
        h = hashlib.new(c.sig_algo, c.tbs).digest()
        if rsa_pkcs1_verify(c.n, c.e, c.sig, h, c.sig_algo):
            return f"RSA {c.sig_algo} verified against the key in the certificate"
        return "mismatch"


# ---- AIS ---------------------------------------------------------------------------------------------------------

AIS_MAGIC = 0x41504954
AIS_CMDS = {0x58535901: ("LOAD", None), 0x58535902: ("VALCRC", 2), 0x58535903: ("ENCRC", 0), 0x58535904: ("DISCRC", 0),
            0x58535905: ("JMP", 1), 0x58535906: ("JMPCLOSE", 1), 0x58535907: ("BOOTTBL", 4), 0x5853590A: ("FILL", 4),
            0x5853590D: ("FNLOAD", None), 0x58535963: ("SEQREAD", 0)}
MAX_AIS_CMDS = 4096


def walk_ais(f, offset: int, avail: int) -> tuple[list[dict], int | None, int]:
    """(commands, entry point, bytes used). Raises NotThisFormat when the stream is not a plausible AIS file."""
    pos = 4
    cmds: list[dict] = []
    entry = None
    while len(cmds) < MAX_AIS_CMDS:
        w = read_at(f, offset + pos, 4)
        if len(w) < 4:
            break
        cmd = struct.unpack("<I", w)[0]
        if cmd not in AIS_CMDS:
            raise NotThisFormat("AIS command")
        name, nargs = AIS_CMDS[cmd]
        if name == "LOAD":
            hdr = read_at(f, offset + pos + 4, 8)
            if len(hdr) < 8:
                break
            addr, ln = struct.unpack("<II", hdr)
            if ln % 4 or ln > MAX_IMAGE:
                raise NotThisFormat("AIS load size")
            cmds.append({"cmd": name, "pos": pos + 12, "addr": addr, "size": ln})
            pos += 12 + ln
        elif name == "FNLOAD":
            hdr = read_at(f, offset + pos + 4, 4)
            if len(hdr) < 4:
                break
            n = struct.unpack("<I", hdr)[0] >> 16
            if n > 16:
                raise NotThisFormat("AIS function arguments")
            cmds.append({"cmd": name, "pos": pos})
            pos += 8 + 4 * n
        else:
            cmds.append({"cmd": name, "pos": pos})
            if name == "JMPCLOSE":
                arg = read_at(f, offset + pos + 4, 4)
                if len(arg) == 4:
                    entry = struct.unpack("<I", arg)[0]
                    pos += 8
                    return cmds, entry, pos
                break
            pos += 4 + 4 * nargs
        if pos > avail:
            break
    return cmds, entry, min(pos, avail)


class TiAis(Handler):
    name = "ti-ais"
    fmt = "ti-ais"
    magics = [(0, b"TIPA")]
    priority = 50

    def probe(self, f, offset, size):
        try:
            cmds, entry, used = walk_ais(f, offset, size - offset)
        except NotThisFormat:
            return None
        if not cmds or (entry is None and not any(c["cmd"] == "LOAD" for c in cmds)):
            return None  # a stream with no section and no end is too short to be told from any other "TIPA" file
        return self.match(offset, used)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2) - offset
            cmds, entry, used = walk_ais(f, offset, avail)
            ctx.meta.update({"ti_ais_commands": ",".join(c["cmd"] for c in cmds if c["cmd"] != "LOAD") or "none",
                             "ti_ais_sections": sum(1 for c in cmds if c["cmd"] == "LOAD"),
                             "ti_ais_entry": f"{entry:#x}" if entry is not None else "none"})
            if entry is None or used > avail:
                ctx.warn("ti-ais: the stream is not closed by a jump-and-close command (truncated)")
            ctx.add_file("ais_header.bin", read_at(f, offset, 4))
            idx = 0
            for c in cmds:
                if c["cmd"] != "LOAD" or c["pos"] + c["size"] > avail:
                    continue
                f.seek(offset + c["pos"])
                ctx.add_file(f"section_{idx:02d}_{c['addr']:08x}.bin", f, length=c["size"],
                             meta={"load_address": f"{c['addr']:#x}"})
                idx += 1
            ctx.consumed = used


# ---- OMAP / Sitara / DRA7 (MLO) ----------------------------------------------------------------------------------

CH_HEADER = 0x200
CH_KEY = 0xC0C0C0C1


class TiOmapCh(Handler):
    """The OMAP "configuration header" image (``MLO`` of AM335x, AM57xx, DRA7xx, OMAP3): a table of contents of 32-byte
    entries {offset, size, 12 unused, 12-byte name} ending in 0xffffffff, a CHSETTINGS record, zero padding to 0x200, and the
    GP header {size, load address} followed by the SPL. the OMAP image tool of U-Boot (``tools/omap*.c`` and ``gpheader.h``) defines the
    layout; the size counts the 8-byte GP header itself. Verified on the MLO files of Debian ``u-boot-omap`` (am335x,
    am57xx, dra7xx, igep00x0). The header carries no checksum, so only the sizes are checked."""

    name = "ti-omap-ch"
    fmt = "ti-omap-ch"
    magics = [(0, b"\x40\x00\x00\x00\x0c\x00\x00\x00")]
    carvable = False
    priority = 52

    @staticmethod
    def _head(f, offset: int, size: int) -> dict:
        head = read_at(f, offset, CH_HEADER + 8)
        if len(head) < CH_HEADER + 8 or size - offset <= CH_HEADER + 8:  # the extracted ch_header.bin must not open again
            raise NotThisFormat("short")
        names = []
        pos = 0
        while pos + 32 <= CH_HEADER:
            off, ln = struct.unpack_from("<II", head, pos)
            if off == 0xFFFFFFFF and ln == 0xFFFFFFFF:
                break
            nm = head[pos + 20:pos + 32].split(b"\0", 1)[0]
            if not nm or not all(65 <= c <= 90 or 48 <= c <= 57 or c == 95 for c in nm) or off + ln > CH_HEADER:
                raise NotThisFormat("TOC entry")
            names.append((nm.decode(), off, ln))
            pos += 32
        else:
            raise NotThisFormat("TOC end")
        if not names or names[0][0] != "CHSETTINGS" or names[0][2] < 12:
            raise NotThisFormat("CHSETTINGS")
        key, valid, version = struct.unpack_from("<IBB", head, names[0][1])
        if key != CH_KEY:
            raise NotThisFormat("CHSETTINGS key")
        gp_size, load = struct.unpack_from("<II", head, CH_HEADER)
        if gp_size < 8 or gp_size > 1 << 26:
            raise NotThisFormat("GP header size")
        return {"toc": [n for n, _o, _l in names], "valid": valid, "version": version, "gp_size": gp_size, "load": load}

    def probe(self, f, offset, size):
        try:
            hd = self._head(f, offset, size)
        except NotThisFormat:
            return None
        return self.match(offset, min(CH_HEADER + hd["gp_size"], size - offset), load_address=f"{hd['load']:#x}")

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            avail = f.seek(0, 2) - offset
            hd = self._head(f, offset, avail)
            total = CH_HEADER + hd["gp_size"]
            ctx.meta.update({"ti_omap_load_address": f"{hd['load']:#x}", "ti_omap_toc": ",".join(hd["toc"]),
                             "ti_omap_settings_version": hd["version"], "ti_omap_settings_valid": hd["valid"]})
            ctx.add_file("ch_header.bin", read_at(f, offset, CH_HEADER + 8))
            have = min(total, avail) - (CH_HEADER + 8)
            if have > 0:
                f.seek(offset + CH_HEADER + 8)
                ctx.add_file("payload.bin", f, length=have, meta={"load_address": f"{hd['load']:#x}"})
            if total > avail:
                ctx.warn(f"ti-omap-ch: the GP header says {hd['gp_size']} bytes, the file has {avail - CH_HEADER} (truncated)")
            ctx.consumed = min(total, avail)


HANDLERS = [TiK3, TiAis, TiOmapCh]
