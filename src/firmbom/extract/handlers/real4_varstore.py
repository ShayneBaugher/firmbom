"""UEFI NVRAM variable stores (the non-volatile variable firmware volume, e.g. OVMF's ``OVMF_VARS.fd`` or the NVRAM
region of a BIOS image): the variables, and the certificates of the Secure Boot databases among them.

Layout: EDK2 ``MdeModulePkg/Include/Guid/VariableFormat.h`` (``VARIABLE_STORE_HEADER``, ``VARIABLE_HEADER``,
``AUTHENTICATED_VARIABLE_HEADER``) and the UEFI specification, section "Signature Database"
(``EFI_SIGNATURE_LIST``, ``EFI_CERT_X509_GUID``). The volume is an FFS-less firmware volume whose file system GUID is
``EFI_SYSTEM_NV_DATA_FV_GUID`` (FFF12B8D-7696-4C8B-A985-2747075B4F50); behind its header sits the store header
{GUID format, u32 size, u8 format 0x5A, u8 state 0xFE, u16 + u32 reserved} (28 bytes) and the variables, each 4-byte
aligned: header {u16 0x55AA, u8 state, u8 reserved, u32 attributes, [authenticated stores: u64 monotonic counter,
EFI_TIME 16 bytes, u32 public key index], u32 name size, u32 data size, GUID vendor}, the UCS-2 name (``name size``
bytes, NUL included), the data. A state of 0x3F is a variable in force (VAR_ADDED); 0x3D and 0x3E are deleted or being
replaced and are counted, not emitted.

Each variable in force is a file ``<name>-<vendor guid>.bin`` with its attributes in the metadata. A variable that is a
signature database (a list of ``EFI_SIGNATURE_LIST`` that tiles the data exactly) also gets its X.509 certificates as
``<name>-<vendor guid>.certs/<n>.der``, which the certificate analysis reads. Hash lists (dbx) stay in the variable's
file. Bytes behind the last variable are free space (0xFF) and ignored.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, NotThisFormat, read_at
from .uefi import _checksum16, guid_str, parse_fv_header

NV_FV_GUID = "FFF12B8D-7696-4C8B-A985-2747075B4F50"
STORES = {"DDCF3616-3275-4164-98B6-FE85707FFE7D": False, "AAF32C78-947B-439A-A180-2E144EC37792": True}
STORE_HEADER = 28
START_ID = 0x55AA
VAR_ADDED = 0x3F
SIG_X509 = "A5C059A1-94E4-4AA7-87B5-AB155C2BF072"
SIG_TYPES = {SIG_X509: "x509", "C1C41626-504C-4092-ACA9-41F936934328": "sha256",
             "3C5766E8-269C-4E34-AA14-ED776E85B3B6": "rsa2048",
             "0B6E5233-A65C-44C9-9407-D9AB83BFC8BD": "sha224", "FF3E5307-9FD0-48C9-85F1-8AD56C701E01": "sha384",
             "093E0FAE-A6C4-4F50-9F1B-D41E2B89C19A": "sha512", "3BD2A492-96C0-4079-B420-FCF98EF103ED": "x509-sha256"}
MAX_VARS = 4096
MAX_NAME = 512


def sig_lists(data: bytes) -> list[tuple[str, int, list[bytes]]] | None:
    """[(type guid, signature size, [entry data])] when ``data`` is a sequence of EFI_SIGNATURE_LIST that tiles it."""
    out = []
    pos = 0
    while pos < len(data):
        if pos + 28 > len(data):
            return None
        typ = guid_str(data[pos:pos + 16])
        total, hsize, ssize = struct.unpack_from("<III", data, pos + 16)
        if total < 28 + hsize or pos + total > len(data) or ssize < 16 or typ not in SIG_TYPES:
            return None
        body = total - 28 - hsize
        if body % ssize:
            return None
        start = pos + 28 + hsize
        out.append((typ, ssize, [data[start + i:start + i + ssize][16:] for i in range(0, body, ssize)]))
        pos += total
    return out or None


def _variables(fv: bytes, hlen: int):
    """(store header info, [(state, attrs, name, vendor, data)], free) of the store behind the volume header."""
    sh = fv[hlen:hlen + STORE_HEADER]
    if len(sh) < STORE_HEADER:
        return None
    kind = guid_str(sh[:16])
    if kind not in STORES:
        return None
    size, fmt, state = struct.unpack_from("<IBB", sh, 16)
    if fmt != 0x5A or size < STORE_HEADER or hlen + size > len(fv):
        return None
    auth = STORES[kind]
    vh = 60 if auth else 32
    end = hlen + size
    pos = hlen + STORE_HEADER
    out = []
    while pos + vh <= end:
        if struct.unpack_from("<H", fv, pos)[0] != START_ID:
            break
        vstate = fv[pos + 2]
        attrs = struct.unpack_from("<I", fv, pos + 4)[0]
        nsize, dsize = struct.unpack_from("<II", fv, pos + vh - 24)
        vendor = guid_str(fv[pos + vh - 16:pos + vh])
        if not 2 <= nsize <= MAX_NAME or nsize % 2:
            return None
        name_at = pos + vh
        data_at = name_at + nsize
        if data_at + dsize > end:
            return None
        name = fv[name_at:data_at].decode("utf-16-le", "replace").split("\x00", 1)[0]
        out.append((vstate, attrs, name, vendor, fv[data_at:data_at + dsize]))
        if len(out) > MAX_VARS:
            return None
        pos = (data_at + dsize + 3) & ~3
    return {"store": kind, "authenticated": auth, "size": size, "state": state}, out


def _safe(name: str) -> str:
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in name)[:64] or "unnamed"


class UefiVarStore(Handler):
    name = "uefi-varstore"
    fmt = "uefi-varstore"
    magics = [(40, b"_FVH")]
    priority = 70  # above uefi-fv, which only names a volume that is not an FFS volume

    def _read(self, f, offset: int, size: int):
        info = parse_fv_header(read_at(f, offset, 72))
        if info is None or info["fs_guid"] != NV_FV_GUID or offset + info["length"] > size:
            return None
        fv = read_at(f, offset, info["length"])
        if len(fv) != info["length"] or _checksum16(fv[:info["header_length"]]) != 0:
            return None
        got = _variables(fv, info["header_length"])
        if got is None or not got[1]:
            return None
        return info, fv, got

    def probe(self, f, offset, size):
        got = self._read(f, offset, size)
        if got is None:
            return None
        info, _fv, (store, variables) = got
        return self.match(offset, info["length"], variables=len(variables), authenticated=store["authenticated"])

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            got = self._read(f, offset, min(f.tell(), offset + length) if length is not None else f.tell())
        if got is None:
            raise NotThisFormat("not an NVRAM variable store")
        info, _fv, (store, variables) = got
        ctx.meta.update(store_guid=store["store"], authenticated=store["authenticated"], volume_length=info["length"])
        used: dict[str, int] = {}
        deleted = 0
        for state, attrs, name, vendor, data in variables:
            ctx.check()
            if state != VAR_ADDED:
                deleted += 1
                continue
            base = f"{_safe(name)}-{vendor}"
            used[base] = used.get(base, 0) + 1
            if used[base] > 1:
                base = f"{base}.{used[base]}"
            lists = sig_lists(data)
            meta = {"efi_variable": name, "efi_vendor_guid": vendor, "efi_attributes": f"{attrs:#x}"}
            if lists:
                meta["signature_lists"] = [{"type": SIG_TYPES[t], "entries": len(e)} for t, _s, e in lists]
            ctx.add_file(f"{base}.bin", data, meta=meta)
            if lists:
                n = 0
                for typ, _ssize, entries in lists:
                    if typ == SIG_X509:
                        for cert in entries:
                            ctx.add_file(f"{base}.certs/{n}.der", cert)
                            n += 1
        ctx.meta["variables_in_force"] = len(variables) - deleted
        ctx.meta["variables_deleted"] = deleted


HANDLERS = [UefiVarStore]
