"""Peripheral firmware blobs (``/lib/firmware`` and vendor partitions) identified from their own headers.

Wi-Fi and Bluetooth controllers load proprietary firmware that the host image ships as files. Their version
is not a free-text string but a field of the loader format, read here the way the Linux drivers read it:

- Qualcomm Atheros ath10k ``firmware-N.bin``: magic ``QCA-ATH10K``, then IEs; IE 0 is the firmware version
  string (``10.4-3.9.0.2-00131``), IE 1 the build timestamp. ath11k/ath12k (``QCOM-ATH11K``/``QCOM-ATH12K``)
  carry a timestamp IE; their subsystem version is the ``QC_IMAGE_VERSION_STRING`` the signature pack reads.
- Intel iwlwifi ``.ucode`` (TLV format, magic ``IWL\\n``): the 64-byte human-readable build name, the
  ``FW_VERSION`` TLV (major.minor.local, as iwlwifi prints it) or else the packed header version.
- Realtek Bluetooth ``rtl_bt/*_fw.bin``: ``Realtech`` (epatch v1, 32-bit firmware version) and ``RTBTCore``
  (epatch v2) headers.
- Intel i915/Xe GuC and HuC: the CSS header (module type 6, vendor 0x8086) with the packed software version
  and BCD build date (``tgl_guc_70.bin``, ``adlp_huc.bin``).
- MediaTek mt76 connac RAM/patch files: the trailer's ``fw_ver`` and ``build_date`` fields
  (``WIFI_RAM_CODE_MT7961_1.bin``), and the patch header's build date (``*_patch_mcu_*.bin``).

Each blob is a firmware component (supplier, proprietary licence) owning its file; when a package already
lists the file (OpenWrt ``ath10k-firmware-qca988x``), the blob is reported as a component embedded in it.
"""

from __future__ import annotations

import posixpath
import re
import struct
from datetime import datetime, timezone

from ...model import ORIGIN_PROPRIETARY, Candidate, Evidence
from ._util import item

MAX_BLOB = 32 << 20
HEAD = 4096
_FW_DIR = re.compile(r"(?i)(?:^|/)(?:lib/firmware|firmware|vendor/firmware|etc/firmware)/")
_ATH = {b"QCA-ATH10K\x00": "ath10k", b"QCOM-ATH11K\x00": "ath11k", b"QCOM-ATH12K\x00": "ath12k"}
_IWL_MAGIC = 0x0A4C5749
_IWL_TLV_FW_VERSION = 36
_IWL_NAME = re.compile(r"^(?P<stem>iwlwifi-.+?)(?:-(?P<api>\d+))?\.ucode$")
_PRINT = re.compile(r"^[\x20-\x7e]+$")
_CANDIDATE_PATH = re.compile(r"(?i)(?:^|/)(?:lib/firmware|firmware|vendor/firmware|etc/firmware|rtl_bt|ath1[012]k)/|"
                             r"\.ucode$|(?:^|/)firmware-\d+\.bin$|_fw\.bin$")
_MTK_VER = re.compile(r"^[\x20-\x7e]{1,10}$")
_MTK_DATE = re.compile(r"^(?:19|20)\d{6}\d{0,6}[a-zA-Z]?$")


def _ascii(b: bytes) -> str | None:
    s = b.split(b"\x00", 1)[0].decode("latin-1").strip()
    return s if s and _PRINT.match(s) else None


def parse_ath(data: bytes) -> dict | None:
    for magic, family in _ATH.items():
        if data.startswith(magic):
            break
    else:
        return None
    out: dict = {"family": family}
    pos = (len(magic) + 3) & ~3
    for _ in range(64):
        if pos + 8 > len(data):
            break
        ie_id, ie_len = struct.unpack_from("<II", data, pos)
        body = data[pos + 8:pos + 8 + ie_len]
        if len(body) < ie_len:
            break
        if family == "ath10k" and ie_id == 0:
            v = _ascii(body[:128])
            if v:
                out["version"] = v
        elif (family == "ath10k" and ie_id == 1) or (family != "ath10k" and ie_id == 0):
            if ie_len >= 4:
                ts = struct.unpack_from("<I", body)[0]
                if 946684800 <= ts <= 4102444800:  # 2000..2100: a real build time, not a stray value
                    out["build_time"] = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        pos += 8 + ((ie_len + 3) & ~3)
    return out


def parse_iwlwifi(data: bytes) -> dict | None:
    if len(data) < 88 or struct.unpack_from("<II", data) != (0, _IWL_MAGIC):
        return None
    out: dict = {"family": "iwlwifi"}
    name = _ascii(data[8:72])
    if name:
        out["build"] = name
    ver, build = struct.unpack_from("<II", data, 72)
    major, minor, api, serial = ver >> 24, (ver >> 16) & 0xFF, (ver >> 8) & 0xFF, ver & 0xFF
    out["api"] = str(api)
    pos = 88
    fw_version = None
    for _ in range(4096):
        if pos + 8 > len(data):
            break
        t, ln = struct.unpack_from("<II", data, pos)
        if t == _IWL_TLV_FW_VERSION and ln >= 12 and pos + 20 <= len(data):
            fmaj, fmin, local = struct.unpack_from("<III", data, pos + 8)
            fw_version = f"{fmaj}.{fmin:08x}.{local}" if fmaj >= 35 else f"{fmaj}.{fmin}.{local}"
            break
        pos += 8 + ((ln + 3) & ~3)
    out["version"] = fw_version or f"{major}.{minor}.{api}.{serial}" + (f".{build}" if build else "")
    return out


def parse_intel_css(data: bytes, base: str) -> dict | None:
    """Intel GPU microcontroller firmware (i915/Xe GuC and HuC) behind the CSS header: module type 6, vendor
    0x8086, header version 1.0; the software version is packed major.minor.patch, the date is BCD."""
    if len(data) < 72:
        return None
    mtype, hlen, hver, _mid, vendor, date = struct.unpack_from("<6I", data)
    if mtype != 6 or vendor != 0x8086 or hver != 0x10000 or not 0x40 <= hlen <= 0x400:
        return None
    sw = struct.unpack_from("<I", data, 64)[0]
    low = base.lower()
    family = "intel-guc" if "guc" in low else "intel-huc" if "huc" in low else "intel-css"
    out = {"family": family, "version": f"{(sw >> 16) & 0xFF}.{(sw >> 8) & 0xFF}.{sw & 0xFF}"}
    d = f"{date:08x}"
    if d.isdigit() and d[:2] in ("19", "20"):
        out["build_date"] = f"{d[:4]}-{d[4:6]}-{d[6:]}"
    build = _ascii(data[52:64])
    if build:
        out["build"] = build
    return out


def parse_realtek_bt(data: bytes) -> dict | None:
    if data.startswith(b"Realtech") and len(data) >= 14:
        fw_ver, patches = struct.unpack_from("<IH", data, 8)
        if 0 < patches < 64:
            return {"family": "realtek-bt", "version": f"0x{fw_ver:08x}", "format": "epatch v1"}
    if data.startswith(b"RTBTCore") and len(data) >= 16:
        fw_ver = struct.unpack_from("<Q", data, 8)[0]
        return {"family": "realtek-bt", "version": f"0x{fw_ver:016x}" if fw_ver else None, "format": "epatch v2"}
    return None


def parse_mediatek(data: bytes, base: str) -> dict | None:
    up = base.upper()
    if "MT7" not in up and "MT6" not in up:
        return None
    if "PATCH" in up and len(data) >= 32:
        date = _ascii(data[:16])
        if date and _MTK_DATE.match(date.replace(" ", "")):
            return {"family": "mediatek", "build_date": date, "kind": "rom patch"}
        return None
    # connac RAM code: struct { u8 chip_id, eco, n_region, format_ver, format_flag, rsv[2]; char fw_ver[10];
    # char build_date[15]; u32 crc; } at the end of the file
    if len(data) < 64:
        return None
    t = data[-36:]
    ver = _ascii(t[7:17])
    date = _ascii(t[17:32])
    if ver and date and _MTK_VER.match(ver) and _MTK_DATE.match(date):
        return {"family": "mediatek", "version": ver, "build_date": date, "kind": "ram code"}
    return None


_SUPPLIER = {"intel-guc": "Intel Corporation", "intel-huc": "Intel Corporation", "intel-css": "Intel Corporation",
             "ath10k": "Qualcomm", "ath11k": "Qualcomm", "ath12k": "Qualcomm", "iwlwifi": "Intel Corporation",
             "realtek-bt": "Realtek Semiconductor Corp.", "mediatek": "MediaTek Inc."}


def _target(path: str, family: str, base: str) -> str:
    if family.startswith("ath1"):
        # ath10k/QCA988X/hw2.0/firmware-5.bin
        segs = path.split("/")
        if family in segs:
            i = segs.index(family)
            return "-".join(s.lower() for s in segs[i + 1:-1]) or "unknown"
        return posixpath.splitext(base)[0].lower()
    if family.startswith("intel-"):
        return re.sub(r"[_-]v?\d+(?:\.\d+)*$", "", posixpath.splitext(base)[0].lower())  # tgl_guc_70.1.1 -> tgl_guc
    if family == "iwlwifi":
        m = _IWL_NAME.match(base)
        return m.group("stem")[len("iwlwifi-"):] if m else posixpath.splitext(base)[0]
    return posixpath.splitext(base)[0].lower()


def identify(data: bytes, path: str) -> dict | None:
    base = posixpath.basename(path)
    info = parse_ath(data) or parse_iwlwifi(data) or parse_realtek_bt(data) or parse_intel_css(data, base)
    if info is None and _FW_DIR.search(path):
        info = parse_mediatek(data, base)
    if info:
        info["target"] = _target(path, info["family"], base)
    return info


def _firmware_name(family: str, target: str | None) -> str:
    """MediaTek's files are named for their role, not their product ("wifi_ram_code_mt7663"): the chip is the
    product, with what tells its images apart (Bluetooth, ROM patch)."""
    chip = re.search(r"mt[67]\d{3}[a-z]?(?![a-z0-9])", target or "") if family == "mediatek" else None
    if chip:
        role = "-bt" if re.search(r"(?:^|_)bt(?:_|$)", target) else ""
        role += "-patch" if "patch" in target else ""
        return f"{chip.group(0)}{role}-firmware"
    return f"{family}-{target}-firmware" if target else f"{family}-firmware"


def detect_peripheral_firmware(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            size = node.size or 0
            if not 16 < size <= MAX_BLOB or not any(_CANDIDATE_PATH.search(n.path) for n in nodes):
                continue  # only files where a loader would look: reading every file's head costs too much
            try:
                head = view.read(node, HEAD)
            except OSError:
                continue
            mtk = any(_FW_DIR.search(n.path) and re.search(r"(?i)mt[67]\d", posixpath.basename(n.path)) for n in nodes)
            if not (head[:12] in _ATH or head.startswith((b"QCA-ATH10K\x00", b"Realtech", b"RTBTCore"))
                    or head[:8] == b"\x00\x00\x00\x00IWL\n" or head[:4] == b"\x06\x00\x00\x00" or mtk):
                continue
            try:
                data = view.read(node, MAX_BLOB)
            except OSError:
                continue
            info = identify(data, node.path)
            if not info:
                continue
            family = info["family"]
            name = _firmware_name(family, info.get("target"))
            props = {"firmbom:firmware_family": family, "firmbom:only_if_unowned": "true", "firmbom:nested_if_owned": "true"}
            if info.get("target"):
                props["firmbom:firmware_file"] = info["target"]
            for k in ("build", "build_time", "build_date", "api", "format", "kind"):
                if info.get(k):
                    props[f"firmbom:firmware_{k}"] = str(info[k])
            quote = "; ".join(f"{k}={info[k]}" for k in ("version", "build", "build_time", "build_date") if info.get(k))
            supplier = _SUPPLIER.get(family)
            if family == "ath10k" and "-ct-" in (info.get("version") or ""):
                supplier = "Candela Technologies"  # ath10k-ct: CT's modified build of the Qualcomm firmware
                props["firmbom:firmware_based_on"] = "Qualcomm"
            out.append(Candidate(
                name=name, version=info.get("version"), type="firmware", supplier=supplier,
                origin=ORIGIN_PROPRIETARY, licenses=["LicenseRef-proprietary"], purl_type="generic",
                files=sorted(n.path for n in nodes), owns_files=True, group_key=f"periph-fw:{sha}", properties=props,
                evidence=[Evidence("firmware-header", f"{family} firmware header", node.path, quote[:200] or family,
                                   0.9)]))
    return out


DETECTORS = [detect_peripheral_firmware]
