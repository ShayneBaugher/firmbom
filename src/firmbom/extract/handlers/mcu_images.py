"""Microcontroller flash layouts.

- ESP-IDF partition table: 32-byte entries {u16 0x50AA, u8 type, u8 subtype, u32 offset, u32 size,
  char label[16], u32 flags} (little endian) up to 0xFFFF padding or an MD5 entry (0xEBEB, 14 x 0xFF,
  md5[16]). Offsets are flash addresses; the table itself sits at a 4 KiB-aligned flash address (0x8000 by
  default, CONFIG_PARTITION_TABLE_OFFSET). A dump may start at flash 0 or at the bootloader's 0x1000 (the
  ``esptool merge_bin`` image of an ESP32), so the flash address of the table is the one at which an app
  partition starts with the ESP image magic 0xE9; without an app in the file, the default 0x8000.
  Every partition is emitted under its label.
- MCUboot image (Zephyr, nRF Connect, Mbed, Apache Mynewt, TF-M): 32-byte header {u32 0x96F3B83D, u32 load
  address, u16 header size, u16 protected TLV size, u32 image size, u32 flags, version {u8 major, u8 minor,
  u16 revision, u32 build}, u32 pad}, the image, then the protected TLV area (0x6908) and the TLV area
  (0x6907) {u16 magic, u16 total} with entries {u16 type, u16 length}. The payload is emitted with the
  header's version, flags and signature algorithm as node metadata.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

# ---------------------------------------------------------------- ESP-IDF partition table

ESP_PT_MAGIC = b"\xaa\x50"
ESP_PT_ENTRY = 32
ESP_PT_MAX = 95  # 3 KiB table
ESP_APP_MAGIC = 0xE9
ESP_TABLE_ADDRS = (0x8000, 0x9000, 0xA000, 0xB000, 0xC000, 0xD000, 0xE000, 0xF000, 0x10000)
ESP_TYPES = {0x00: "app", 0x01: "data", 0x02: "bootloader", 0x03: "partition_table"}
ESP_DATA_SUBTYPES = {0x00: "ota", 0x01: "phy", 0x02: "nvs", 0x03: "coredump", 0x04: "nvs_keys", 0x05: "efuse",
                     0x06: "undefined", 0x80: "esphttpd", 0x81: "fat", 0x82: "spiffs", 0x83: "littlefs"}


def esp_partitions(raw: bytes) -> list[tuple[int, int, int, int, str, int]] | None:
    """(type, subtype, offset, size, label, flags) entries of a table, or None when it is not one."""
    out = []
    for i in range(ESP_PT_MAX + 1):
        e = raw[i * ESP_PT_ENTRY:(i + 1) * ESP_PT_ENTRY]
        if len(e) < ESP_PT_ENTRY:
            return None
        if e[:2] == b"\xff\xff" or e[:2] == b"\xeb\xeb":
            break
        if e[:2] != ESP_PT_MAGIC:
            return None
        ptype, sub, off, size = struct.unpack_from("<BBII", e, 2)
        label_raw = e[12:28].split(b"\0", 1)[0]
        if not label_raw or not all(0x21 <= ch < 0x7F for ch in label_raw):
            return None
        if not size or off % 0x1000 or (ptype == 0 and off % 0x10000) or off + size > 1 << 30:
            return None
        if ptype not in ESP_TYPES and not 0x40 <= ptype <= 0xFE:
            return None
        out.append((ptype, sub, off, size, label_raw.decode("ascii"), struct.unpack_from("<I", e, 28)[0]))
    else:
        return None
    if len(out) < 2:
        return None
    spans = sorted((o, o + s) for _, _, o, s, _, _ in out)
    if any(a[1] > b[0] for a, b in zip(spans, spans[1:])):
        return None  # partitions never overlap
    return out


def _esp_base(f, table_pos: int, file_size: int, parts) -> int | None:
    """File offset of flash address 0 (may be negative for a dump that starts at the bootloader)."""
    apps = [o for t, _, o, _, _, _ in parts if t == 0]
    fallback = None
    for addr in ESP_TABLE_ADDRS:
        base = table_pos - addr
        if any(o <= addr for _, _, o, _, _, _ in parts):
            continue  # every partition lies after the table
        if fallback is None and addr == 0x8000:
            fallback = base
        for o in apps:
            if 0 <= base + o < file_size and read_at(f, base + o, 1) == bytes([ESP_APP_MAGIC]):
                return base
    return fallback


class EspPartitionTable(Handler):
    name = "esp-partition-table"
    magics = [(0, ESP_PT_MAGIC)]
    priority = 55

    def _layout(self, f, offset: int, size: int):
        if offset % 0x1000:
            return None
        parts = esp_partitions(read_at(f, offset, ESP_PT_ENTRY * (ESP_PT_MAX + 1)))
        if parts is None:
            return None
        base = _esp_base(f, offset, size, parts)
        if base is None:
            return None
        inside = [p for p in parts if base + p[2] < size]
        if not inside:
            return None
        return parts, base, min(size, max(base + p[2] + p[3] for p in inside))

    def probe(self, f, offset, size):
        lay = self._layout(f, offset, size)
        if lay is None:
            return None
        parts, base, end = lay
        return self.match(offset, end - offset, partitions=len(parts), table_flash_offset=f"{offset - base:#x}")

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            if length is not None:
                size = min(size, offset + length)
            lay = self._layout(f, offset, size)
            if lay is None:
                raise NotThisFormat("ESP partition table")
            parts, base, _end = lay
            ctx.meta["table_flash_offset"] = f"{offset - base:#x}"
            # merged images (esptool merge_bin, IDE flash images) end after the last written byte: later
            # partitions are absent and the last one is short; that is the layout, not damage
            absent: list[str] = []
            for ptype, sub, off, psize, label, flags in parts:
                start = base + off
                if start >= size:
                    absent.append(label)
                    continue
                n = min(psize, size - start)
                kind = ESP_TYPES.get(ptype, f"custom-{ptype:#x}")
                sub_name = ESP_DATA_SUBTYPES.get(sub, f"{sub:#x}") if ptype == 1 else (
                    "factory" if ptype == 0 and sub == 0 else f"ota_{sub - 0x10}" if ptype == 0 and 0x10 <= sub < 0x20
                    else "test" if ptype == 0 and sub == 0x20 else f"{sub:#x}")
                f.seek(start)
                safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in label)
                ctx.add_file(f"{safe}.bin", f, length=n, meta={
                    "esp_partition_type": kind, "esp_partition_subtype": sub_name,
                    "flash_offset": f"{off:#x}", "esp_partition_encrypted": bool(flags & 1),
                    "partition_size": psize, "truncated": n < psize})
            if absent:
                ctx.meta["partitions_absent"] = absent


# ---------------------------------------------------------------- MCUboot

MCUBOOT_MAGIC = 0x96F3B83D
TLV_INFO = 0x6907
TLV_PROT_INFO = 0x6908
MCUBOOT_FLAGS = {0x01: "pic", 0x04: "encrypted-aes128", 0x08: "encrypted-aes256", 0x10: "non-bootable",
                 0x20: "ram-load", 0x100: "rom-fixed", 0x200: "compressed-lzma1", 0x400: "compressed-lzma2",
                 0x800: "compressed-arm-thumb"}
MCUBOOT_SIGS = {0x20: "RSA-2048-PSS", 0x21: "ECDSA-P224", 0x22: "ECDSA-P256", 0x23: "RSA-3072-PSS",
                0x24: "Ed25519", 0x25: "pure-signature"}
MCUBOOT_HASHES = {0x10: "SHA-256", 0x11: "SHA-384", 0x12: "SHA-512"}
MCUBOOT_ENC = {0x30: "RSA-2048-OAEP", 0x31: "AES-KW", 0x32: "ECIES-P256", 0x33: "ECIES-X25519"}
MAX_TLV = 0x10000


def mcuboot_image(f, offset: int, end: int) -> dict | None:
    """Header fields, TLV types and total length of an MCUboot image at ``offset``, or None."""
    hdr = read_at(f, offset, 32)
    if len(hdr) < 32:
        return None
    magic, load, hsize, psize, isize, flags = struct.unpack_from("<IIHHII", hdr)
    major, minor, rev, build = struct.unpack_from("<BBHI", hdr, 20)
    if magic != MCUBOOT_MAGIC or not 32 <= hsize <= 0x10000 or not isize:
        return None
    pos = offset + hsize + isize
    tlv_types: list[int] = []
    for want in ((TLV_PROT_INFO,) if psize else ()) + (TLV_INFO,):
        info = read_at(f, pos, 4)
        if len(info) < 4:
            return None
        tmagic, total = struct.unpack("<HH", info)
        if tmagic != want or total < 4 or total > MAX_TLV or pos + total > end:
            return None
        body = read_at(f, pos + 4, total - 4)
        i = 0
        while i + 4 <= len(body):
            t, ln = struct.unpack_from("<HH", body, i)
            tlv_types.append(t)
            i += 4 + ln
        if i != len(body):
            return None  # entries must tile the area exactly
        pos += total
    return {"load": load, "header_size": hsize, "image_size": isize, "flags": flags,
            "version": f"{major}.{minor}.{rev}" + (f"+{build}" if build else ""),
            "tlv_types": tlv_types, "length": pos - offset}


class McuBoot(Handler):
    name = "mcuboot"
    magics = [(0, struct.pack("<I", MCUBOOT_MAGIC))]
    priority = 60

    def probe(self, f, offset, size):
        img = mcuboot_image(f, offset, size)
        if img is None:
            return None
        return self.match(offset, img["length"], version=img["version"])

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            img = mcuboot_image(f, offset, offset + length if length is not None else 1 << 62)
            if img is None:
                raise NotThisFormat("MCUboot image")
            flags = [v for k, v in sorted(MCUBOOT_FLAGS.items()) if img["flags"] & k]
            types = img["tlv_types"]
            meta = {"mcuboot_version": img["version"], "mcuboot_load_address": f"{img['load']:#x}",
                    "mcuboot_flags": ",".join(flags)}
            for table, key in ((MCUBOOT_SIGS, "mcuboot_signature"), (MCUBOOT_HASHES, "mcuboot_hash"),
                               (MCUBOOT_ENC, "mcuboot_key_encryption")):
                found = sorted({table[t] for t in types if t in table})
                if found:
                    meta[key] = ",".join(found)
            if 0x50 in types:
                meta["mcuboot_security_counter"] = "present"
            ctx.meta.update(meta)
            f.seek(offset + img["header_size"])
            name = "image.enc" if img["flags"] & 0x0C else "image.bin"
            ctx.add_file(name, f, length=img["image_size"], meta=meta)


# ---------------------------------------------------------------- DfuSe (STM32 USB DFU)

DFUSE_MAX_TARGETS = 16
DFUSE_MAX_ELEMENTS = 4096


def dfuse_layout(f, offset: int, end: int):
    """DfuSe file {"DfuSe", u8 version 1, u32 image size, u8 targets}, targets {"Target", u8 alt, u32 named,
    char name[255], u32 size, u32 elements}, elements {u32 address, u32 size, data}; the DFU suffix follows."""
    hdr = read_at(f, offset, 11)
    if len(hdr) < 11 or hdr[:5] != b"DfuSe" or hdr[5] != 1:
        return None
    total, ntargets = struct.unpack_from("<IB", hdr, 6)
    if not 1 <= ntargets <= DFUSE_MAX_TARGETS or total < 11 or offset + total > end:
        return None
    pos = offset + 11
    targets = []
    for _ in range(ntargets):
        th = read_at(f, pos, 274)
        if len(th) < 274 or th[:6] != b"Target":
            return None
        alt, named = th[6], struct.unpack_from("<I", th, 7)[0]
        name = th[11:266].split(b"\0", 1)[0].decode("latin-1") if named else ""
        tsize, nelem = struct.unpack_from("<II", th, 266)
        if nelem > DFUSE_MAX_ELEMENTS or pos + 274 + tsize > offset + total:
            return None
        epos, elems = pos + 274, []
        for _ in range(nelem):
            eh = read_at(f, epos, 8)
            if len(eh) < 8:
                return None
            addr, esize = struct.unpack("<II", eh)
            if epos + 8 + esize > pos + 274 + tsize:
                return None
            elems.append((addr, epos + 8, esize))
            epos += 8 + esize
        targets.append((alt, name, elems))
        pos += 274 + tsize
    if pos != offset + total:
        return None
    length = total + 16 if read_at(f, offset + total + 8, 3) == b"UFD" else total
    return targets, length


class DfuSe(Handler):
    name = "dfuse"
    magics = [(0, b"DfuSe")]
    priority = 60

    def probe(self, f, offset, size):
        lay = dfuse_layout(f, offset, size)
        if lay is None:
            return None
        return self.match(offset, lay[1], targets=len(lay[0]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            lay = dfuse_layout(f, offset, offset + length if length is not None else 1 << 62)
            if lay is None:
                raise NotThisFormat("DfuSe file")
            for alt, name, elems in lay[0]:
                safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name)[:40]
                for addr, pos, esize in elems:
                    f.seek(pos)
                    ctx.add_file(f"target{alt}{'-' + safe if safe else ''}/{addr:08x}.bin", f, length=esize,
                                 meta={"load_address": f"{addr:#x}", "dfuse_target": name or str(alt)})


HANDLERS = [EspPartitionTable, McuBoot, DfuSe]
