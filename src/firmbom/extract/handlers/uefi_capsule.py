"""UEFI capsules found by their header, so the firmware volumes inside are reached by structure.

EFI_CAPSULE_HEADER (UEFI spec 8.5.3), little endian: GUID[16], u32 HeaderSize, u32 Flags, u32 CapsuleImageSize.
Recognised capsule GUIDs: the FMP capsule (6DCBD5ED-...), the generic/Intel capsule (3B6686BD-...), the AMI Aptio
signed and unsigned capsules, two vendor variants (Toshiba/Phoenix) and the Windows UX display capsule.

- FMP capsule (EFI_FIRMWARE_MANAGEMENT_CAPSULE_HEADER): u32 version, u16 driver count, u16 payload count, u64 item
  offsets (from the start of that header). Embedded drivers are emitted as ``driver-N.efi``; each payload item has an
  FMP_CAPSULE_IMAGE_HEADER (version 1: 32 bytes, 2: +8, 3: +16) naming the update image type GUID and carrying the
  image, emitted as ``image-N-<guid>.bin``. A ``MSS1`` payload header (the fwupd/Microsoft FMP header: signature,
  header size, firmware version, lowest supported version) is stripped and its versions recorded.
- AMI Aptio capsule: the standard header is followed by u16 RomImageOffset and u16 RomLayoutOffset; the flash image
  starts at RomImageOffset. Signed Aptio capsules carry a certificate in the bytes before it.
- Other capsules: the bytes after HeaderSize are emitted as ``payload.bin``.

The emitted files are ordinary blobs, so the engine finds the firmware volumes (and nested capsules) inside them
with the existing handlers. Lengths are bounds-checked; nothing is decompressed here.
"""

from __future__ import annotations

import struct
import uuid

from ..base import Handler, NotThisFormat, read_at

CAPSULE_GUIDS = {
    "6DCBD5ED-E82D-4C44-BDA1-7194199AD92A": "fmp",
    "3B6686BD-0D76-4030-B70E-B5519E2FC5A0": "efi",
    "4A3CA68B-7723-48FB-803D-578CC1FEC44D": "aptio-signed",
    "14EEBB90-890A-43DB-AED1-5D3C4588A418": "aptio",
    "3BE07062-1D51-45A2-832B-F093257ED461": "toshiba",
    "539182B9-ABB5-4391-B69A-E3A943F72FCC": "phoenix",
    "3B8C8162-188C-46A4-AEC9-BE43F1D65697": "windows-ux",
}
_BY_BYTES = {uuid.UUID(g).bytes_le: (g, k) for g, k in CAPSULE_GUIDS.items()}
MIN_HDR = 28
MAX_HDR = 0x10000
MAX_ITEMS = 256
FLAG_NAMES = {0x10000: "persist-across-reset", 0x20000: "populate-system-table", 0x40000: "initiate-reset"}
MSS1 = 0x3153534D


def _guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(b))).upper()


def _header(f, offset: int, end: int):
    h = read_at(f, offset, 32)
    if len(h) < MIN_HDR or bytes(h[:16]) not in _BY_BYTES:
        raise NotThisFormat("capsule guid")
    hsize, flags, total = struct.unpack_from("<3I", h, 16)
    if not MIN_HDR <= hsize <= min(MAX_HDR, total) or total > end:
        raise NotThisFormat("capsule sizes")
    return _BY_BYTES[bytes(h[:16])], hsize, flags, total, h


def _fmp(data: bytes, ctx, emit) -> None:
    if len(data) < 8:
        raise NotThisFormat("fmp header")
    version, ndrv, npay = struct.unpack_from("<IHH", data, 0)
    n = ndrv + npay
    if n > MAX_ITEMS or 8 + 8 * n > len(data):
        raise NotThisFormat("fmp item count")
    offs = list(struct.unpack_from(f"<{n}Q", data, 8))
    if any(o < 8 + 8 * n or o >= len(data) for o in offs):
        raise NotThisFormat("fmp item offset")
    ctx.meta["fmp_version"] = version
    bounds = sorted(set(offs + [len(data)]))
    for i, o in enumerate(offs[:ndrv]):
        end = bounds[bounds.index(o) + 1]
        emit(f"driver-{i}.efi", data[o:end], {"fmp": "driver"})
    for i, o in enumerate(offs[ndrv:]):
        if o + 32 > len(data):
            ctx.warn(f"FMP payload item {i} header truncated")
            continue
        ver = struct.unpack_from("<I", data, o)[0]
        hsz = {1: 32, 2: 40, 3: 48}.get(ver)
        if hsz is None:
            ctx.warn(f"FMP payload item {i}: unknown image header version {ver}")
            continue
        type_id = _guid(data[o + 4:o + 20])
        index = data[o + 20]
        isize, vsize = struct.unpack_from("<II", data, o + 24)
        if o + hsz + isize > len(data):
            ctx.warn(f"FMP payload item {i} runs past the capsule")
            continue
        img = data[o + hsz:o + hsz + isize]
        meta = {"fmp": "image", "image_type_guid": type_id, "image_index": index, "vendor_code_bytes": vsize}
        if len(img) >= 16 and struct.unpack_from("<I", img, 0)[0] == MSS1:
            hs, fw, low = struct.unpack_from("<III", img, 4)
            if 16 <= hs <= len(img):
                meta.update({"fw_version": fw, "lowest_supported_version": low})
                img = img[hs:]
        emit(f"image-{i}-{type_id}.bin", img, meta)


class UefiCapsule(Handler):
    name = "uefi-capsule"
    magics = [(0, g) for g in _BY_BYTES]
    is_filesystem = False
    priority = 60

    def probe(self, f, offset, size):
        try:
            (g, kind), hsize, flags, total, _ = _header(f, offset, size - offset)
        except NotThisFormat:
            return None
        return self.match(offset, total, kind=kind, guid=g)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = length if length is not None else src.stat().st_size - offset
            (g, kind), hsize, flags, total, h = _header(f, offset, end)
            ctx.meta.update({"capsule_guid": g, "capsule_kind": kind, "capsule_flags": hex(flags),
                             "capsule_flag_names": [n for b, n in FLAG_NAMES.items() if flags & b]})
            start = hsize
            if kind in ("aptio", "aptio-signed") and len(h) >= 32:
                rom = struct.unpack_from("<H", h, 28)[0]
                if hsize <= rom < total or MIN_HDR + 4 <= rom < total:
                    start = rom
                    ctx.meta["rom_image_offset"] = rom
            data = read_at(f, offset + start, total - start)
            if len(data) != total - start:
                raise NotThisFormat("capsule truncated")

            def emit(name: str, blob: bytes, meta: dict) -> None:
                ctx.add_file(name, blob, meta=meta)

            if kind == "fmp":
                _fmp(data, ctx, emit)
            elif kind == "windows-ux":
                ctx.meta["note"] = "display image capsule, no firmware"
                emit("ux-image.bin", data, {})
            else:
                emit("payload.bin", data, {"capsule_kind": kind})
            if kind == "aptio-signed":
                ctx.meta["signed"] = True


HANDLERS = [UefiCapsule]
