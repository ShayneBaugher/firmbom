"""Android specifics: APK manifests (binary AXML), APEX manifests and NOTICE license files.

* APK: AndroidManifest.xml members under ``<x>.apk/`` are decoded (AXML chunks) for package,
  versionName/versionCode and a literal application label.
* APEX: apex_manifest.json / apex_manifest.pb (protobuf: name=1, version=2).
* NOTICE.xml.gz / NOTICE.html.gz: per-file licence texts; each listed file becomes a
  ``notice-license:<path>`` candidate with the SPDX-ish ids found in its section.
"""

from __future__ import annotations

import json
import logging
import posixpath
import re
import struct
import zlib

from ...model import Candidate, Evidence, Node
from ._util import TEXT_LIMIT, detection_roots, node_at

log = logging.getLogger("firmbom.detect.android")

NOTICE_PATHS = ("/system/etc/NOTICE.xml.gz", "/system/etc/NOTICE.html.gz",
                "/product/etc/NOTICE.xml.gz", "/vendor/etc/NOTICE.xml.gz")
MAX_NOTICE_ENTRIES = 5000
MAX_GUNZIP = 64 << 20

RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_XML_START_ELEMENT = 0x0102
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12


def detect_android_meta(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for node in view.leaf_files():
        path = node.path
        try:
            if path.endswith("/AndroidManifest.xml") and ".apk/" in path:
                c = _apk(view, node)
            elif path.endswith("/apex_manifest.json") or path.endswith("/apex_manifest.pb"):
                c = _apex(view, node)
            else:
                c = None
        except Exception:  # noqa: BLE001
            log.debug("skipping %s", path, exc_info=True)
            c = None
        if c is not None:
            out.append(c)
    for root in detection_roots(view):
        for p in NOTICE_PATHS:
            try:
                out.extend(_notices(view, root, p))
            except Exception:  # noqa: BLE001
                log.debug("notice %s in %s failed", p, root.label, exc_info=True)
    return out


DETECTORS = [detect_android_meta]


# --- binary XML (AXML) -------------------------------------------------------------

def parse_axml(data: bytes) -> list[tuple[str, dict[str, object]]]:
    """Start elements in document order: (element name, {attribute name: value})."""
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != RES_XML:
        raise ValueError("not an AXML document")
    end = min(struct.unpack_from("<I", data, 4)[0], len(data))
    pos = struct.unpack_from("<H", data, 2)[0] or 8
    strings: list[str] = []
    elements: list[tuple[str, dict[str, object]]] = []
    while pos + 8 <= end:
        ctype, _hsz, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or pos + csize > end:
            break
        if ctype == RES_STRING_POOL:
            strings = _string_pool(data, pos)
        elif ctype == RES_XML_START_ELEMENT:
            ext = pos + 16  # after chunk header, line number and comment
            name_idx = struct.unpack_from("<I", data, ext + 4)[0]
            a_start = struct.unpack_from("<H", data, ext + 8)[0]
            a_size = struct.unpack_from("<H", data, ext + 10)[0] or 20
            a_count = struct.unpack_from("<H", data, ext + 12)[0]
            attrs: dict[str, object] = {}
            for i in range(min(a_count, 256)):
                a = ext + a_start + i * a_size
                if a + 20 > len(data):
                    break
                _ns, nm, raw, _vsz, _res, vtype, vdata = struct.unpack_from("<IIIHBBI", data, a)
                name = _str(strings, nm)
                if vtype == TYPE_STRING:
                    attrs[name] = _str(strings, vdata)
                elif vtype == TYPE_INT_DEC:
                    attrs[name] = struct.unpack("<i", struct.pack("<I", vdata))[0]
                elif vtype == TYPE_INT_HEX:
                    attrs[name] = vdata
                elif vtype == TYPE_INT_BOOLEAN:
                    attrs[name] = bool(vdata)
                elif raw != 0xFFFFFFFF:
                    attrs[name] = _str(strings, raw)
            elements.append((_str(strings, name_idx), attrs))
        pos += csize
    return elements


def _str(strings: list[str], idx: int) -> str:
    return strings[idx] if 0 <= idx < len(strings) else ""


def _string_pool(data: bytes, pos: int) -> list[str]:
    count, _styles, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, pos + 8)
    utf8 = bool(flags & 0x100)
    count = min(count, (len(data) - pos) // 4)
    base = pos + strings_start
    out: list[str] = []
    for i in range(count):
        off = struct.unpack_from("<I", data, pos + 28 + 4 * i)[0]
        try:
            p = base + off
            if utf8:
                _, p = _varlen8(data, p)
                blen, p = _varlen8(data, p)
                out.append(data[p:p + blen].decode("utf-8", "replace"))
            else:
                ulen, p = _varlen16(data, p)
                out.append(data[p:p + 2 * ulen].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def _varlen8(data: bytes, p: int) -> tuple[int, int]:
    b = data[p]
    p += 1
    if b & 0x80:
        return ((b & 0x7F) << 8) | data[p], p + 1
    return b, p


def _varlen16(data: bytes, p: int) -> tuple[int, int]:
    v = struct.unpack_from("<H", data, p)[0]
    p += 2
    if v & 0x8000:
        return ((v & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0], p + 2
    return v, p


def _apk(view, node: Node) -> Candidate | None:
    elements = parse_axml(view.read(node, 8 << 20))
    manifest = next((a for n, a in elements if n == "manifest"), None)
    if not manifest:
        return None
    package = manifest.get("package")
    if not isinstance(package, str) or not package:
        return None
    vname = manifest.get("versionName")
    vcode = manifest.get("versionCode")
    version = vname if isinstance(vname, str) and vname else (str(vcode) if vcode is not None else None)
    label = next((a.get("label") for n, a in elements if n == "application"), None)
    apk = node.path[: node.path.find(".apk/") + 4]
    return Candidate(
        name=package,
        version=version,
        type="application",
        origin="unknown",
        purl_type="generic",
        namespace="android",
        files=[apk],
        evidence=[Evidence(method="package-metadata:apk-manifest",
                           detail=f"AndroidManifest.xml of {posixpath.basename(apk)}",
                           location=node.path,
                           quote=f"package={package}" + (f" versionName={vname}" if vname else "")
                           + (f" versionCode={vcode}" if vcode is not None else ""),
                           confidence=0.9)],
        properties={"firmbom:label": label} if isinstance(label, str) and label else {},
        group_key=f"apk:{package}",
        owns_files=True,
    )


# --- APEX ----------------------------------------------------------------------------

def _apex(view, node: Node) -> Candidate | None:
    data = view.read(node, 1 << 20)
    if node.path.endswith(".json"):
        obj = json.loads(data.decode("utf-8", "replace"))
        name, version = obj.get("name"), obj.get("version")
    else:
        name, version = _apex_pb(data)
    if not isinstance(name, str) or not name:
        return None
    version_s = None if version is None else str(version)
    return Candidate(
        name=name,
        version=version_s,
        type="framework",
        origin="unknown",
        purl_type="generic",
        group_key=f"apex:{name}",
        owns_files=False,
        evidence=[Evidence(method="package-metadata:apex", detail="APEX manifest", location=node.path,
                           quote=f"name={name} version={version_s or ''}", confidence=0.9)],
    )


def _apex_pb(data: bytes) -> tuple[str | None, int | str | None]:
    """Minimal protobuf reader for ApexManifest: field 1 = name (string), field 2 = version."""
    name: str | None = None
    version: int | str | None = None
    p = 0
    steps = 0
    while p < len(data) and steps < 1000:
        steps += 1
        key, p = _varint(data, p)
        field, wt = key >> 3, key & 7
        if wt == 0:
            val, p = _varint(data, p)
            if field == 2:
                version = val
        elif wt == 2:
            ln, p = _varint(data, p)
            chunk = data[p:p + ln]
            p += ln
            if field == 1:
                name = chunk.decode("utf-8", "replace")
            elif field == 2:
                version = chunk.decode("utf-8", "replace")
        elif wt == 1:
            p += 8
        elif wt == 5:
            p += 4
        else:
            break
    return name, version


def _varint(data: bytes, p: int) -> tuple[int, int]:
    shift = 0
    val = 0
    while True:
        b = data[p]
        p += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, p
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


# --- NOTICE files --------------------------------------------------------------------

_LICENSE_CHECKS = (
    ("Apache-2.0", lambda t: "apache license" in t and "version 2.0" in t),
    ("GPL-2.0-only", lambda t: "gnu general public license" in t and "version 2" in t),
    ("LGPL-2.1-only", lambda t: "gnu lesser general public" in t),
    ("BSD-3-Clause", lambda t: "bsd" in t and "neither the name" in t),
    ("BSD-2-Clause", lambda t: "bsd" in t and "neither the name" not in t),
    ("MIT", lambda t: "mit license" in t or "permission is hereby granted, free of charge" in t),
    ("OpenSSL", lambda t: "openssl license" in t),
)


def license_ids(text: str) -> list[str]:
    unwrapped = text.replace("<![CDATA[", " ").replace("]]>", " ")  # keep the licence text, drop markup
    low = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", unwrapped)).lower()
    out: list[str] = []
    for spdx, check in _LICENSE_CHECKS:  # BSD-2 and BSD-3 checks are mutually exclusive
        if check(low):
            out.append(spdx)
    return out


def notice_entries(text: str) -> list[tuple[str, str]]:
    """(listed path, licence text) pairs from NOTICE.xml (file-name / file-content) or NOTICE.html (headings)."""
    entries: list[tuple[str, str]] = []
    contents = {m.group(1): m.group(2) for m in re.finditer(
        r'<file-content\s+content-id="([^"]+)"[^>]*>(.*?)</file-content>', text, re.S)}
    names = list(re.finditer(r"<file-name([^>]*)>(.*?)</file-name>", text, re.S))
    if names:
        for i, m in enumerate(names):
            path = m.group(2).strip()
            cid = re.search(r'content-id="([^"]+)"', m.group(1))
            if cid and cid.group(1) in contents:
                body = contents[cid.group(1)]
            else:
                end = names[i + 1].start() if i + 1 < len(names) else len(text)
                body = text[m.end():end]
            entries.append((path, body))
        return entries
    heads = list(re.finditer(r"<h[1-3][^>]*>(.*?)</h[1-3]>", text, re.S | re.I))
    for i, m in enumerate(heads):
        path = re.sub(r"<[^>]+>", "", m.group(1)).strip()
        if "/" not in path and "." not in path:
            continue
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        entries.append((path, text[m.end():end]))
    return entries


def _notices(view, root, notice_path: str) -> list[Candidate]:
    node = node_at(root, notice_path)
    if node is None or node.kind != "file":
        return []
    if node.extracted:
        kids = [k for k in view.tree.kids(node.id) if k.kind == "file" and k.sha256]
        if not kids:
            return []
        raw = view.read(kids[0], TEXT_LIMIT)
    else:
        raw = view.read(node, TEXT_LIMIT)
        if raw[:2] == b"\x1f\x8b":
            raw = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, MAX_GUNZIP)
    text = raw.decode("utf-8", "replace")
    out: list[Candidate] = []
    seen: set[str] = set()
    for path, body in notice_entries(text)[:MAX_NOTICE_ENTRIES]:
        if not path or path in seen:
            continue
        seen.add(path)
        lic = license_ids(body)
        listed = node_at(root, path)
        out.append(Candidate(
            name=posixpath.basename(path) or path,
            version=None,
            type="file",
            origin="open-source",
            licenses=lic,
            purl_type="generic",
            files=[listed.path] if listed is not None and listed.kind == "file" else [],
            evidence=[Evidence(method="android-notice", detail=f"licence notice in {notice_path}",
                               location=node.path, quote=path[:300], confidence=0.8 if lic else 0.5)],
            properties={"firmbom:notice_license_for": path},
            group_key=f"notice-license:{path}",
            owns_files=False,
        ))
    return out
