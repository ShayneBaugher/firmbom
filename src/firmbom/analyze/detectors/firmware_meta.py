"""Structured identity records that bare-metal / RTOS build systems compile into firmware.

- ESP-IDF ``esp_app_desc_t`` (magic 0xABCD5432): project name, app version, IDF version, build date.
  The IDF release is the dotted part of the descriptor's ``idf_ver`` (the raw string is kept as a property).
- ESP-IDF components named by their compiled source paths (``<IDF>/components/<name>/...``, the examples' shared
  components), at the descriptor's release unless the directory is a separate upstream project (a signature
  names it, or ``IDF_UPSTREAM_DIRS`` lists it), which never takes the IDF's release.
- The application the descriptor names is identified by that header record: a component of the same name
  compiled into it stays a component of its own.
- Zephyr ``"Booting Zephyr OS build"`` banners are handled by the signature pack; Zephyr's source layout and
  version command by ``build_paths``.
"""

from __future__ import annotations

import re
import struct
import zlib

from ... import esp_image
from ...model import ORIGIN_OSS, ORIGIN_UNKNOWN, Candidate, Evidence
from ._util import item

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


# The ESP8266_RTOS_SDK links its application descriptor first in the flash-mapped segment (components/esp8266/ld/
# esp8266.ld: iram0_2_seg at 0x40200010, ".rodata_desc ... Should be the first"), so the image's segment header just
# before the descriptor carries a load address in the 0x4020_0000 window. An ESP32-family build keeps it in DROM
# (0x3F00_0000-0x3F7F_FFFF, 0x3C00_0000 and up); no ESP32 chip loads its descriptor in the 0x402xxxxx window.
ESP8266_FLASH_WINDOW = (0x40200000, 0x40300000)


def _esp8266_descriptor(data: bytes, off: int) -> bool:
    """The descriptor at ``off`` sits at the start of an ESP image segment loaded in the ESP8266's flash window.

    The file is an image whose segments are known: an ESP8266 V1/V2 image (``esp_image.parse_image``: its irom0 segment
    is the flash-mapped one) or one with the 24-byte header (``esp_image.ext_segments``): the segment must start at
    ``off``. A file that is neither (an image inside a larger file) is judged by the segment header just before ``off``."""
    img = esp_image.parse_image(data) if data[:1] in (b"\xe9", b"\xea") else None
    if img is not None:
        return any(s.offset == off and s.kind == "irom0" and s.size >= 256 for s in img.segments)
    chain = esp_image.ext_segments(data)
    if chain is not None:
        return any(s.offset == off and ESP8266_FLASH_WINDOW[0] <= s.load < ESP8266_FLASH_WINDOW[1] and s.size >= 256
                   for s in chain)
    if off < 8:
        return False
    load, size = struct.unpack_from("<II", data, off - 8)
    return ESP8266_FLASH_WINDOW[0] <= load < ESP8266_FLASH_WINDOW[1] and size >= 256


# A compiled ESP-IDF source path names its component: "<IDF>/components/<name>/.../x.c". The build maps the IDF
# checkout to "IDF"; debug info and unmapped builds keep the checkout's own directory, under any prefix
# ("/opt/esp/idf/components/..." in Espressif's container image, "/home/u/esp-idf-v5.4/components/..."). The
# examples' shared components are IDF's too: "<IDF>/examples/common_components/<name>/" (protocol_examples_common),
# "<IDF>/examples/<...>/components/<name>/" and "<IDF>/examples/<...>/common/<name>/" (nimble_peripheral_utils).
# Only compiled sources count: headers say what was included.
_IDF_COMPONENT = re.compile(rb"(?<![\w.-])(?:IDF|idf|esp-idf)[\w.+-]{0,40}/"
                            rb"(?:components|examples/(?:[\w.+-]{1,64}/){0,6}?(?:common_components|components|common))/"
                            rb"([A-Za-z][\w+-]{0,63})/([^\x00]{0,300}?\.(?:c|cc|cpp|cxx|S))\x00")

# Component directories (below components/) that hold a separate upstream project with its own release: never
# the IDF's release. A project the signature database knows takes that identity (lwip, mbedtls, wpa_supplicant
# are found by their directory name); these are the ones whose directory names no signature, or that sit below
# an IDF wrapper component (console/argtable3 inside the IDF's console component).
IDF_UPSTREAM_DIRS = {
    "http_parser": "http_parser",
    "console/argtable3": "argtable3",
    "bt/host/nimble/nimble": "nimble",
    "heap/tlsf": "tlsf",  # the heap allocator, a submodule of espressif/tlsf (Matthew Conte's TLSF)
}
# identity of the upstream projects above that the signature database does not hold: (supplier, licence)
IDF_UPSTREAM_INFO = {
    "http_parser": ("Joyent, Inc. and other Node contributors", "MIT"),
    "argtable3": (None, "BSD-3-Clause"),
}


def _idf_components(data: bytes) -> dict[str, str]:
    """{component directory name: the path that names it}; an upstream project nested in a component
    (``IDF_UPSTREAM_DIRS``) is listed under its nested directory ("console/argtable3") as well."""
    out: dict[str, str] = {}
    if b"components/" not in data and b"/common/" not in data:
        return out
    nested = [k for k in IDF_UPSTREAM_DIRS if "/" in k]
    for m in _IDF_COMPONENT.finditer(data):
        name = m.group(1).decode("ascii")
        quote = m.group(0)[:200].decode("ascii", "replace")
        out.setdefault(name, quote)
        rel = name + "/" + m.group(2).decode("ascii", "replace")
        for k in nested:
            if rel.startswith(k + "/"):
                out.setdefault(k, quote)
    return out


# The second-stage bootloader is an ESP image of its own: at flash 0x0 (ESP32-C3 and the other newer chips) or 0x1000
# (ESP32, ESP32-S2), before the partition table, in a merged flash image or as a file of its own. Its banner and its
# own descriptor (the IDF version string at image offset 0x28, the first segment's data) name it; an application image
# carries the application descriptor instead and never this banner.
ESP_IMAGE_MAGIC = 0xE9
ESP_IMAGE_HEADER = 24
BOOTLOADER_BANNER = b"2nd stage bootloader"
BOOTLOADER_IDF_OFFSET = 0x28
BOOTLOADER_SCAN = 0x8000  # the head of a file: the bootloader image lies below the partition table at 0x8000
BOOTLOADER_MAX = 0x10000  # a bootloader image on its own is smaller than this (it must fit below the partition table)
_IDF_VER_FIELD = re.compile(rb"^v?(\d+\.\d+(?:\.\d+)?)([\x20-\x7e]{0,20})$")


def _esp_image_end(data: bytes, off: int) -> int | None:
    """End (exclusive) of the ESP image at ``off`` when its segments fit and its checksum byte is right, else None."""
    if off + ESP_IMAGE_HEADER > len(data) or data[off] != ESP_IMAGE_MAGIC or not 1 <= data[off + 1] <= 16:
        return None
    pos = off + ESP_IMAGE_HEADER
    acc = 0xEF  # the checksum is the XOR of every segment's data, seeded with 0xEF
    for _ in range(data[off + 1]):
        if pos + 8 > len(data):
            return None
        _load, size = struct.unpack_from("<II", data, pos)
        pos += 8
        if size == 0 or pos + size > len(data):
            return None
        for b in data[pos:pos + size]:
            acc ^= b
        pos += size
    check = pos + (15 - pos) % 16  # the checksum byte ends the image on a 16-byte boundary
    if check >= len(data) or data[check] != acc:
        return None
    return check + 1 + (32 if data[off + 23] == 1 else 0)  # a SHA-256 digest follows when the header says so


def _esp_bootloader(data: bytes) -> dict | None:
    """The second-stage bootloader of ``data`` (its image offset, IDF version as stated, the raw field), or None."""
    if BOOTLOADER_BANNER not in data:
        return None
    for off in (0x0, 0x1000):
        if _esp_image_end(data, off) is None:
            continue
        field = data[off + BOOTLOADER_IDF_OFFSET: off + BOOTLOADER_IDF_OFFSET + 32].split(b"\x00", 1)[0]
        m = _IDF_VER_FIELD.match(field)
        if m is not None:
            return {"offset": off, "stated": m.group(1).decode("ascii"), "idf": field.decode("ascii")}
    return None


_SIGS: dict | None = None  # the signature index by name, built once per process


def _upstream_project(name: str):
    """The signature entry of a component directory that is a separate upstream project (wpa_supplicant, lwip,
    mbedtls), or None: such a component carries that project's own release, supplier and licence, not the IDF's."""
    global _SIGS
    if _SIGS is None:
        from .build_paths import _sig_index
        _SIGS = _sig_index()
    low = name.lower()
    return _SIGS.get(low) or _SIGS.get(low.replace("_", "-"))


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


def _update_container_sightings(view, facts):
    """Sightings from update containers: Vector VBF files and DFU images (one per distinct payload)."""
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
        with item(facts, nodes[0].path):
            if view.read(nodes[0], 3, offset=nodes[0].size - 8) != b"UFD":
                continue  # the suffix is checked before reading the whole file for its CRC
            data = view.read(nodes[0], nodes[0].size)
            info = dfu_suffix(data[-16:], zlib.crc32(data[:-4]) ^ 0xFFFFFFFF)
            if info:
                out.append(_dfu(nodes, info))
    return out


def detect_firmware_meta(view, facts) -> list[Candidate]:
    out = _update_container_sightings(view, facts)
    # the second-stage bootloader sits before the partitions of a merged flash image, so it is not a leaf of the tree.
    # Read the head (the bootloader lies below 0x8000, the partition table) of the files that can hold one, each
    # distinct file once: a file a partition table was carved from, and a small file that is an ESP image or
    # unrecognised data (a bootloader.bin on its own). Not every file: a root filesystem has tens of thousands.
    flash = {n.parent for n in view.tree.nodes if n.fmt == "esp-partition-table" and n.parent is not None}
    seen: set[str] = set()
    for n in view.tree.nodes:
        with item(facts, n.path):
            if n.kind != "file" or not n.sha256 or n.sha256 in seen or (n.size or 0) < 0x1000:
                continue
            if n.id not in flash and not (n.fmt in (None, "data", "esp-image") and (n.size or 0) <= BOOTLOADER_MAX):
                continue
            seen.add(n.sha256)
            head = view.read(n, BOOTLOADER_SCAN)
            boot = _esp_bootloader(head)
            if boot is not None:
                out.append(Candidate(
                    name="bootloader", version=boot["stated"], type="library", supplier="Espressif Systems",
                    origin=ORIGIN_OSS, licenses=["Apache-2.0"], purl_type="generic", files=[n.path],
                    group_key="idf-component:bootloader", owns_files=False,
                    properties={"firmbom:embedded": "true", "firmbom:build_system": "esp-idf",
                                "firmbom:idf_version": boot["idf"],
                                "firmbom:version_basis": "second-stage bootloader image: its own IDF version field"},
                    evidence=[Evidence("firmware:esp_bootloader_desc", "IDF version in the second-stage bootloader's own "
                                       "descriptor", f"{n.path}#0x{boot['offset'] + BOOTLOADER_IDF_OFFSET:x}",
                                       boot["idf"], 0.9)]))
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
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
            comps = _idf_components(data)
            files = [n.path for n in nodes]
            if SD_MAGIC in data and node.fmt != "elf":
                out.extend(_softdevice_candidates(node, files, data))
            if ESP_MAGIC not in data and not comps:
                continue
            idf_release = None  # the dotted IDF release the app descriptor states ("v5.4.5-dirty" -> "5.4.5")
            for off, d in (_esp_descs(data) if ESP_MAGIC in data else []):
                quote = f"project={d['project']} version={d['version']} idf={d['idf']} built={d['date']} {d['time']}".strip()
                loc = f"{node.path}#0x{off:x}"
                ver = d["version"].lstrip("v") if re.match(r"^v?\d", d["version"]) else d["version"]
                # the descriptor names the application the image is: a library or component of the same name compiled
                # into it (the IDF "spiffs" example links the spiffs component) stays a component of its own, so the
                # application is identified by the image's header record, as an MCUboot image is
                out.append(Candidate(name=d["project"], version=ver, type="application", origin=ORIGIN_UNKNOWN,
                                     purl_type="generic", files=files, group_key=f"esp-app:{d['project']}", owns_files=True,
                                     evidence=[Evidence("firmware:esp_app_desc", "ESP-IDF application descriptor", loc,
                                                        quote, 0.95)],
                                     properties={"firmbom:build_date": f"{d['date']} {d['time']}".strip(),
                                                 "firmbom:idf_version": d["idf"],
                                                 "firmbom:identity_basis": "image-header"}))
                idf = re.match(r"^v?(\d+\.\d+(?:\.\d+)?)", d["idf"])
                idf_release = idf_release or (idf.group(1) if idf else None)
                if _esp8266_descriptor(data, off):
                    # the ESP8266_RTOS_SDK v3 keeps the IDF's descriptor, but its own release numbering: "v3.4" is the
                    # SDK's release, not ESP-IDF's
                    out.append(Candidate(name="esp8266-rtos-sdk", version=idf.group(1) if idf else d["idf"],
                                         type="framework", supplier="Espressif Systems", origin=ORIGIN_OSS,
                                         licenses=["Apache-2.0"], purl_type="generic", files=files,
                                         group_key="sig:esp8266_rtos_sdk", owns_files=False, description="ESP8266 RTOS SDK",
                                         evidence=[Evidence("firmware:esp_app_desc",
                                                            "version in the application descriptor of an ESP8266 image "
                                                            "(the descriptor's segment loads in the 0x4020xxxx flash window)",
                                                            loc, d["idf"], 0.9)],
                                         properties={"firmbom:embedded": "true", "firmbom:idf_version": d["idf"]}))
                    continue
                out.append(Candidate(name="esp-idf", version=idf.group(1) if idf else d["idf"], type="framework",
                                     supplier="Espressif Systems", origin=ORIGIN_OSS, licenses=["Apache-2.0"],
                                     purl_type="generic", cpe="espressif:esp-idf", files=files, group_key="sig:esp_idf",
                                     owns_files=False,
                                     evidence=[Evidence("firmware:esp_app_desc", "IDF version in the application descriptor",
                                                        loc, d["idf"], 0.95)],
                                     properties={"firmbom:embedded": "true", "firmbom:idf_version": d["idf"]}))
            if comps:
                if idf_release is None:
                    # no descriptor: the framework is still named by its component directories, release unknown
                    out.append(Candidate(name="esp-idf", version=None, type="framework", supplier="Espressif Systems",
                                         origin=ORIGIN_OSS, licenses=["Apache-2.0"], purl_type="generic",
                                         cpe="espressif:esp-idf", files=files, group_key="sig:esp_idf", owns_files=False,
                                         evidence=[Evidence("framework-layout:esp-idf-component",
                                                            "ESP-IDF component directory of a compiled source",
                                                            node.path, next(iter(comps.values())), 0.7)],
                                         properties={"firmbom:embedded": "true"}))
                for name, quote in sorted(comps.items()):
                    ev = [Evidence("framework-layout:esp-idf-component", "ESP-IDF component directory of a compiled source",
                                   node.path, quote, 0.8)]
                    props = {"firmbom:embedded": "true", "firmbom:build_system": "esp-idf"}
                    upstream = IDF_UPSTREAM_DIRS.get(name)
                    if upstream is None and "/" in name:
                        continue
                    sig = _upstream_project(upstream or name)
                    if sig is None and upstream is not None:
                        # a vendored upstream project the signature database does not know: its own name, supplier
                        # and licence, release unknown here (its version string, if any, is another detector's)
                        supplier, lic = IDF_UPSTREAM_INFO.get(upstream, (None, None))
                        out.append(Candidate(name=upstream, version=None, type="library", supplier=supplier,
                                             origin=ORIGIN_OSS, licenses=[lic] if lic else [], purl_type="generic",
                                             files=files, group_key=f"idf-upstream:{upstream}", owns_files=False,
                                             properties=props, evidence=ev))
                        continue
                    if sig is not None:
                        # a vendored upstream project: its own identity, release unknown here (its signature may find it)
                        out.append(Candidate(name=sig.name, version=None, type=sig.type, supplier=sig.supplier,
                                             origin=sig.origin, licenses=[sig.license] if sig.license else [],
                                             purl_type=sig.purl_type, cpe=sig.cpe, files=files, group_key=f"sig:{sig.id}",
                                             owns_files=False, properties=props, description=sig.title, evidence=ev))
                        continue
                    # IDF's own components take its supplier and licence. The framework's release is the host's, not
                    # the component's: a component's version comes only from evidence about that component (a vendored
                    # upstream such as http_parser is 2.7.0 in IDF 5.4.5), so the host release is kept as a property.
                    if idf_release:
                        props = {**props, "firmbom:host_release": f"{idf_release} (ESP-IDF release of the host; "
                                                                 f"the component's own release is not stated)"}
                    out.append(Candidate(name=name, version=None, type="library", supplier="Espressif Systems",
                                         origin=ORIGIN_OSS, licenses=["Apache-2.0"], purl_type="generic", files=files,
                                         group_key=f"idf-component:{name}", owns_files=False, properties=props,
                                         evidence=ev))
    return out


DETECTORS = [detect_firmware_meta]
