"""Structured identity records that bare-metal / RTOS build systems compile into firmware.

- ESP-IDF ``esp_app_desc_t`` (magic 0xABCD5432): project name, app version, IDF version, build date.
- Zephyr ``"Booting Zephyr OS build"`` banners are handled by the signature pack.
"""

from __future__ import annotations

import re
import struct
import zlib

from ...model import ORIGIN_OSS, ORIGIN_UNKNOWN, Candidate, Evidence

ESP_MAGIC = b"\x32\x54\xcd\xab"
SCAN_LIMIT = 32 << 20
SCAN_FMTS = {None, "data", "elf", "esp-image", "esp-app"}
_PRINT = re.compile(rb"^[\x20-\x7e]*$")


def _cstr(b: bytes) -> str | None:
    s = b.split(b"\x00", 1)[0]
    if not s or not _PRINT.match(s):
        return None
    return s.decode("ascii")


def _esp_descs(data: bytes) -> list[tuple[int, dict[str, str]]]:
    out = []
    pos = data.find(ESP_MAGIC)
    while pos != -1 and len(out) < 16:
        rec = data[pos:pos + 256]
        if len(rec) >= 256:
            version = _cstr(rec[16:48])
            project = _cstr(rec[48:80])
            time_ = _cstr(rec[80:96])
            date = _cstr(rec[96:112])
            idf = _cstr(rec[112:144])
            # all text fields must be clean, and the IDF version must look like one
            if version and project and idf and re.match(r"^v?\d+\.\d+", idf):
                out.append((pos, {"version": version, "project": project, "time": time_ or "", "date": date or "",
                                  "idf": idf, "secure_version": str(struct.unpack_from("<I", rec, 4)[0])}))
        pos = data.find(ESP_MAGIC, pos + 4)
    return out


SD_MAGIC = b"\xdb\xe5\xb1\x51"  # 0x51B1E5DB, nrf_sdm.h SD_MAGIC_NUMBER
SD_INFO_OFFSET = 0x2000  # the info struct's place in a SoftDevice (SD_INFO_STRUCT_OFFSET)
MBR_SIZE = 0x1000


def _softdevices(data: bytes) -> list[dict]:
    """Nordic SoftDevice info structs: size byte, magic, SoftDevice size, FWID, SoftDevice ID (140 = S140) and
    version (major * 1000000 + minor * 1000 + bugfix), at SoftDevice start + 0x2000. A SoftDevice placed after
    the 4 KiB MBR (every SoftDevice since S1xx v2) has the MBR in front of it, which holds no version."""
    out = []
    pos = data.find(SD_MAGIC)
    while pos != -1 and len(out) < 4:
        st = pos - 4
        if st >= SD_INFO_OFFSET and st % 4 == 0 and len(data) >= st + 0x18:
            size_b = data[st]
            sd_size, fwid, sd_id, ver = struct.unpack_from("<IHxxII", data, st + 8)
            major, minor, bugfix = ver // 1000000, ver // 1000 % 1000, ver % 1000
            if 0x10 <= size_b <= 0x80 and 0x8000 <= sd_size <= 0x80000 and 100 <= sd_id <= 999 \
                    and 1 <= major <= 30 and (size_b > 0x14 or ver == 0):
                start = st - SD_INFO_OFFSET
                sp, reset = struct.unpack_from("<II", data, 0) if len(data) >= 8 else (0, 0)
                mbr = start == MBR_SIZE and 0x20000000 <= sp < 0x20100000 and 0 < reset < MBR_SIZE and reset & 1
                out.append({"offset": st, "start": start, "variant": f"S{sd_id}", "fwid": fwid, "size": sd_size,
                            "version": f"{major}.{minor}.{bugfix}" if size_b > 0x14 else None, "mbr": bool(mbr)})
        pos = data.find(SD_MAGIC, pos + 4)
    return out


def _softdevice_candidates(node, files: list[str], data: bytes) -> list[Candidate]:
    out = []
    for sd in _softdevices(data):
        loc = f"{node.path}#0x{sd['offset']:x}"
        quote = f"{sd['variant']} FWID 0x{sd['fwid']:04X} version {sd['version'] or '?'}"
        out.append(Candidate(
            name="nordic-softdevice", version=sd["version"], type="firmware", supplier="Nordic Semiconductor",
            origin="proprietary", licenses=["LicenseRef-proprietary"], purl_type="generic",
            cpe="nordicsemi:softdevice", files=files, group_key="sig:nordic_softdevice", owns_files=True,
            evidence=[Evidence("firmware:softdevice_info", "Nordic SoftDevice info struct", loc, quote, 0.95)],
            properties={"firmbom:softdevice_variant": sd["variant"], "firmbom:softdevice_fwid": f"0x{sd['fwid']:04X}",
                        "firmbom:identity_basis": "image-header"}))
        if sd["mbr"]:
            out.append(Candidate(
                name="nordic-mbr", version=None, type="firmware", supplier="Nordic Semiconductor",
                origin="proprietary", licenses=["LicenseRef-proprietary"], purl_type="generic", files=files,
                group_key="nordic-mbr", owns_files=False,
                evidence=[Evidence("firmware:softdevice_info", "Nordic master boot record: the 4 KiB in front of a "
                                   "SoftDevice that starts at 0x1000, with its own vector table", f"{node.path}#0x0",
                                   "MBR at 0x0-0xfff", 0.8)],
                properties={"firmbom:embedded": "true"}))
    return out


_SIGNED_SUFFIX = re.compile(r"(?i)(?:[._-](?:signed|confirmed|encrypted|update|app|image))+$")


def _mcuboot(node) -> Candidate | None:
    """The image an MCUboot header wraps: the header's version is the application's own."""
    meta = node.meta or {}
    version = meta.get("mcuboot_version")
    if not version:
        return None
    container = node.path.rsplit("/", 1)[0]
    stem = container.rsplit("/", 1)[-1]
    stem = re.sub(r"\.(?:bin|hex|img|elf)$", "", stem, flags=re.I)
    name = _SIGNED_SUFFIX.sub("", stem) or stem or "mcuboot-image"
    props = {"firmbom:" + k: str(v) for k, v in sorted(meta.items()) if k.startswith("mcuboot_") and v}
    props["firmbom:identity_basis"] = "image-header"
    if meta.get("mcuboot_signature"):
        props["firmbom:secure_boot"] = "mcuboot"
    return Candidate(name=name, version=version, type="firmware", origin=ORIGIN_UNKNOWN, purl_type="generic",
                     files=[node.path], group_key=f"mcuboot:{container}", owns_files=True,
                     evidence=[Evidence("firmware:mcuboot", "MCUboot image header version", container,
                                        f"version {version}", 0.9)],
                     properties=props)


def _vbf(container: str, nodes) -> Candidate:
    """An ECU flash file: its software part number is the identity the vehicle's flash tooling uses."""
    meta = nodes[0].meta
    pn = (meta.get("vbf_sw_part_number") or "").split(",")[0].strip()
    stem = re.sub(r"\.vbf$", "", container.rsplit("/", 1)[-1], flags=re.I)
    props = {"firmbom:" + k: str(v) for k, v in sorted(meta.items()) if k.startswith("vbf_") and v not in ("", None)}
    props["firmbom:identity_basis"] = "image-header"
    if meta.get("vbf_signed"):
        props["firmbom:secure_boot"] = "VBF signature"
    return Candidate(name=pn or stem, version=meta.get("vbf_sw_version") or None, type="firmware",
                     origin=ORIGIN_UNKNOWN, purl_type="generic", files=[n.path for n in nodes],
                     group_key=f"vbf:{container}", owns_files=True,
                     evidence=[Evidence("firmware:vbf", "VBF header software part number", container,
                                        f"sw_part_number {pn}" if pn else stem, 0.9 if pn else 0.6)],
                     properties=props)


_USB_VENDORS: dict[str, str] | None = None
DFU_MAX = 64 << 20
DFU_FMTS = {None, "data", "dfuse"}


def usb_vendor(vid: int) -> str | None:
    global _USB_VENDORS
    if _USB_VENDORS is None:
        import json
        from pathlib import Path
        p = Path(__file__).resolve().parent.parent.parent / "data" / "usb_vendors.json"
        _USB_VENDORS = {k: v for k, v in json.loads(p.read_text(encoding="utf-8")).items() if not k.startswith("_")}
    return _USB_VENDORS.get(f"{vid:04x}")


def dfu_suffix(tail: bytes, whole_crc: int | None) -> dict | None:
    """USB DFU suffix (last 16 bytes): bcdDevice, idProduct, idVendor, bcdDFU, "UFD", bLength 16, dwCRC (CRC-32
    of everything before it, without the final complement)."""
    if len(tail) < 16 or tail[-8:-5] != b"UFD" or tail[-5] != 16:
        return None
    dev, pid, vid, bcd_dfu = struct.unpack_from("<HHHH", tail, len(tail) - 16)
    if bcd_dfu not in (0x0100, 0x011A):
        return None
    crc = struct.unpack_from("<I", tail, len(tail) - 4)[0]
    if whole_crc is not None and crc != whole_crc:
        return None
    return {"vid": vid, "pid": pid, "bcd_device": dev, "dfuse": bcd_dfu == 0x011A}


def _dfu(nodes, info: dict) -> Candidate:
    vid, pid, dev = info["vid"], info["pid"], info["bcd_device"]
    supplier = usb_vendor(vid)
    stem = re.sub(r"\.dfu$", "", nodes[0].path.rsplit("/", 1)[-1], flags=re.I)
    version = None if dev in (0xFFFF, 0) else f"{dev >> 8:x}.{dev & 0xFF:02x}"
    return Candidate(name=stem, version=version, type="firmware", supplier=supplier, origin=ORIGIN_UNKNOWN,
                     purl_type="generic", files=[n.path for n in nodes], group_key=f"dfu:{nodes[0].path}",
                     owns_files=True,
                     properties={"firmbom:usb_id": f"{vid:04x}:{pid:04x}", "firmbom:dfu_bcd_device": f"{dev:#06x}",
                                 "firmbom:dfu_format": "DfuSe" if info["dfuse"] else "DFU 1.0",
                                 "firmbom:identity_basis": "image-header"},
                     evidence=[Evidence("firmware:dfu", "USB DFU suffix (CRC verified)", nodes[0].path,
                                        f"idVendor {vid:04x} idProduct {pid:04x}", 0.8)])


def detect_firmware_meta(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    vbf: dict[str, list] = {}
    for node in view.leaf_files():
        if node.meta and node.meta.get("mcuboot_version"):
            c = _mcuboot(node)
            if c is not None:
                out.append(c)
        if node.meta and "vbf_signed" in node.meta:
            vbf.setdefault(node.path.rsplit("/", 1)[0], []).append(node)
    out.extend(_vbf(k, v) for k, v in sorted(vbf.items()))
    dfu: dict[str, list] = {}
    for n in view.tree.nodes:
        if n.kind == "file" and n.sha256 and 32 <= (n.size or 0) <= DFU_MAX and (
                n.fmt in DFU_FMTS or n.path.lower().endswith(".dfu")):
            dfu.setdefault(n.sha256, []).append(n)
    for sha, nodes in sorted(dfu.items()):
        try:
            if view.read(nodes[0], 3, offset=nodes[0].size - 8) != b"UFD":
                continue  # the suffix is checked before reading the whole file for its CRC
            data = view.read(nodes[0], nodes[0].size)
        except OSError:
            continue
        info = dfu_suffix(data[-16:], zlib.crc32(data[:-4]) ^ 0xFFFFFFFF)
        if info:
            out.append(_dfu(nodes, info))
    for sha, nodes in view.unique_leaf_files().items():
        node = nodes[0]
        if node.fmt not in SCAN_FMTS or (node.size or 0) < 256:
            continue
        if node.fmt == "elf":
            # app descriptors exist only in ESP32-family builds (Xtensa / 32-bit RISC-V)
            ef = facts.elf(node) or {}
            arch = str(ef.get("arch") or "").lower()
            if not ("xtensa" in arch or ("riscv" in arch and ef.get("class") == 32)):
                continue
        try:
            data = view.read(node, SCAN_LIMIT)
        except OSError:
            continue
        files = [n.path for n in nodes]
        if SD_MAGIC in data and node.fmt != "elf":
            out.extend(_softdevice_candidates(node, files, data))
        if ESP_MAGIC not in data:
            continue
        for off, d in _esp_descs(data):
            quote = f"project={d['project']} version={d['version']} idf={d['idf']} built={d['date']} {d['time']}".strip()
            loc = f"{node.path}#0x{off:x}"
            ver = d["version"].lstrip("v") if re.match(r"^v?\d", d["version"]) else d["version"]
            out.append(Candidate(name=d["project"], version=ver, type="application", origin=ORIGIN_UNKNOWN,
                                 purl_type="generic", files=files, group_key=f"esp-app:{d['project']}", owns_files=True,
                                 evidence=[Evidence("firmware:esp_app_desc", "ESP-IDF application descriptor", loc,
                                                    quote, 0.95)],
                                 properties={"firmbom:build_date": f"{d['date']} {d['time']}".strip()}))
            # "-dirty" marks a build tree with local changes to the release, not another release
            idf = re.match(r"^v?(\d+\.\d+(?:\.\d+)?(?:-(?!dirty$)[\w.]+)?)", d["idf"])
            out.append(Candidate(name="esp-idf", version=idf.group(1) if idf else d["idf"], type="framework",
                                 supplier="Espressif Systems", origin=ORIGIN_OSS, licenses=["Apache-2.0"],
                                 purl_type="generic", cpe="espressif:esp-idf", files=files, group_key="sig:esp_idf",
                                 owns_files=False,
                                 evidence=[Evidence("firmware:esp_app_desc", "IDF version in the application descriptor",
                                                    loc, d["idf"], 0.95)],
                                 properties={"firmbom:embedded": "true"}))
    return out


DETECTORS = [detect_firmware_meta]
