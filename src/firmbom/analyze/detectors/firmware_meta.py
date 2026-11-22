"""Structured identity records that bare-metal / RTOS build systems compile into firmware.

- ESP-IDF ``esp_app_desc_t`` (magic 0xABCD5432): project name, app version, IDF version, build date.
- Zephyr ``"Booting Zephyr OS build"`` banners are handled by the signature pack.
"""

from __future__ import annotations

import re
import struct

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
        if ESP_MAGIC not in data:
            continue
        files = [n.path for n in nodes]
        for off, d in _esp_descs(data):
            quote = f"project={d['project']} version={d['version']} idf={d['idf']} built={d['date']} {d['time']}".strip()
            loc = f"{node.path}#0x{off:x}"
            ver = d["version"].lstrip("v") if re.match(r"^v?\d", d["version"]) else d["version"]
            out.append(Candidate(name=d["project"], version=ver, type="application", origin=ORIGIN_UNKNOWN,
                                 purl_type="generic", files=files, group_key=f"esp-app:{d['project']}", owns_files=True,
                                 evidence=[Evidence("firmware:esp_app_desc", "ESP-IDF application descriptor", loc,
                                                    quote, 0.95)],
                                 properties={"firmbom:build_date": f"{d['date']} {d['time']}".strip()}))
            idf = re.match(r"^v?(\d+\.\d+(?:\.\d+)?(?:-[\w.]+)?)", d["idf"])
            out.append(Candidate(name="esp-idf", version=idf.group(1) if idf else d["idf"], type="framework",
                                 supplier="Espressif Systems", origin=ORIGIN_OSS, licenses=["Apache-2.0"],
                                 purl_type="generic", cpe="espressif:esp-idf", files=files, group_key="sig:esp_idf",
                                 owns_files=False,
                                 evidence=[Evidence("firmware:esp_app_desc", "IDF version in the application descriptor",
                                                    loc, d["idf"], 0.95)],
                                 properties={"firmbom:embedded": "true"}))
    return out


DETECTORS = [detect_firmware_meta]
