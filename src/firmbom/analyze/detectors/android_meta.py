"""Android specifics: APK manifests (binary AXML), APEX manifests and NOTICE license files.

* APK: AndroidManifest.xml members under ``<x>.apk/`` are decoded (AXML chunks) for package,
  versionName/versionCode and a literal application label.
* APEX: apex_manifest.json / apex_manifest.pb (protobuf: name=1, version=2).
* NOTICE.xml.gz / NOTICE.html.gz: per-file licence texts. Files are grouped by build module (the
  ``lib`` attribute) into components that own those files and carry the SPDX ids found in their
  licence texts. Older notices without module names add nothing.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import struct
import zlib

from ...model import ORIGIN_OSS, ORIGIN_UNKNOWN, Candidate, Evidence, Node
from .. import protowire
from ...core.textscan import blocks
from ._util import TEXT_LIMIT, detection_roots, item, node_at


NOTICE_PATHS = ("/system/etc/NOTICE.xml.gz", "/system/etc/NOTICE.html.gz",
                "/product/etc/NOTICE.xml.gz", "/vendor/etc/NOTICE.xml.gz",
                "/system_ext/etc/NOTICE.xml.gz", "/odm/etc/NOTICE.xml.gz", "/system_dlkm/etc/NOTICE.xml.gz",
                "/vendor_dlkm/etc/NOTICE.xml.gz", "/odm_dlkm/etc/NOTICE.xml.gz")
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
    signing: dict[str, Node] = {}  # apk path -> apk node, "<apk>#v1" -> META-INF signature block
    for n in view.tree.nodes:
        if n.kind != "file" or not n.sha256:
            continue
        if n.path.endswith(".apk"):
            signing[n.path] = n
        elif "/META-INF/" in n.path and n.path.upper().endswith((".RSA", ".DSA", ".EC")) and ".apk/" in n.path:
            signing.setdefault(n.path[:n.path.find(".apk/") + 4] + "#v1", n)
    for node in view.leaf_files():
        path = node.path
        with item(facts, path):  # a manifest that cannot be read: its app is missing from the SBOM
            if path.endswith("/AndroidManifest.xml") and ".apk/" in path:
                c = _apk(view, node, signing)
            elif AAB_MANIFEST.search(path):
                c = _aab(view, node)
            elif path.endswith("/manifest.json") and ".xapk/" in path:
                c = _xapk(view, node)
            elif path.endswith("/apex_manifest.json") or path.endswith("/apex_manifest.pb"):
                c = _apex(view, node)
            else:
                c = None
            if c is not None:
                out.append(c)
    platform_data: list[str] = []
    platform_licenses: list[str] = ["Apache-2.0"]
    for root in detection_roots(view):
        for p in NOTICE_PATHS:
            with item(facts, f"{root.label}{p}"):
                out.extend(_notices(view, root, p, platform_data, platform_licenses))
    with item(facts, "AOSP interface libraries"):
        out.extend(_aosp_interfaces(view, platform_data, platform_licenses))
    return out


# Libraries generated from AOSP interface definitions (hardware/interfaces, frameworks/hardware/interfaces,
# system/hardware/interfaces): HIDL "android.hardware.foo@1.0.so" and AIDL "android.hardware.foo-V2-ndk.so".
# Implementations and services ("-impl", "-service") are left out: vendors ship their own under these names.
AOSP_INTERFACE = re.compile(
    r"^android\.(?:hardware|frameworks|hidl|system)\.[a-z0-9_.]+?"
    r"(?:@\d+\.\d+(?:-(?:adapter-helper|helper|utils?|types|enums))?|-V\d+-(?:ndk|cpp|rust)|-(?:common-)?utils?)"
    r"(?:_platform)?\.so$")
# Platform AIDL stubs built by AOSP (frameworks/av, system/netd, ...): "<name>-aidl-cpp", "<name>_interface-V7-cpp",
# "<name>-V1-ndk", "android.security.<x>-ndk". Only counted on the system partitions: OEM AIDL libraries live in
# vendor/odm and are named "vendor.<oem>...".
AOSP_PLATFORM_AIDL = re.compile(
    r"^(?!vendor\.|com\.)(?:android\.[a-z0-9_.]+-(?:ndk|cpp|rust)"
    r"|[a-z0-9_.-]+?(?:[-_]aidl(?:_interface)?(?:-V\d+)?|_interface(?:-V\d+)?|-V\d+)-(?:cpp|ndk|rust))\.so$")
_SYSTEM_PART = re.compile(r"/(?:system|system_ext)/(?:lib|lib64|apex)/")
# Platform files with no build-module listing of their own: the boot image compiled from the boot class
# path (boot.oat, boot-framework.oat ...) and first-stage init at the root of the boot ramdisk.
_PLATFORM_FILE = re.compile(r"(?:/system/framework/(?:arm|arm64|x86|x86_64|riscv64)/boot(?:-[\w.-]+)?\.(?:oat|art|vdex)"
                            r"|/ramdisk[^/]*(?:/[^/]+\.out)?/init)$")
# Platform Java: framework jars and the javalib of platform APEXes.
_PLATFORM_JAVA = re.compile(r"(?:/(?:system|system_ext|product)/framework|\.c?apex/(?:[^/]+/)*javalib)"
                            r"/[^/]+\.jar$")  # their .odex/.vdex follow the jar's owner (compose ART derivation)
_PROP_FILES = ("/system/build.prop", "/build.prop")


def _aosp_interfaces(view, platform_data: list[str] = (), platform_licenses: list[str] = ("Apache-2.0",)) -> list[Candidate]:
    release = None
    for root in view.fs_roots:
        for p in _PROP_FILES:
            n = node_at(root, p)
            if n is not None and n.kind == "file":
                text = view.read(n, TEXT_LIMIT).decode("utf-8", "replace")
                m = re.search(r"^ro\.build\.version\.release=(\S+)", text, re.M)
                if m:
                    release = release or m.group(1)
    if release is None:
        return []  # not an Android platform image: the names alone are not enough
    files = sorted(n.path for n in view.leaf_files() if n.fmt == "elf" and (
        AOSP_INTERFACE.match(posixpath.basename(n.path)) or _PLATFORM_FILE.search(n.path)
        or (_SYSTEM_PART.search(n.path) and AOSP_PLATFORM_AIDL.match(posixpath.basename(n.path)))))
    files += [n.path for n in view.files()
              if len(n.path) <= 4096 and _PLATFORM_JAVA.search(n.path)]  # quadratic in a hostile, endless path
    files = sorted(set(files) | set(platform_data))
    if not files:
        return []
    return [Candidate(
        name="android", version=release, type="operating-system", origin=ORIGIN_OSS, purl_type="generic",
        files=files, owns_files=True, group_key="os:android", licenses=list(platform_licenses),
        evidence=[Evidence(method="android:aosp-interface",
                           detail="AOSP platform file (interface library, framework or APEX Java library, boot "
                                  "image, first-stage init or data-only build module)",
                           location=files[0], quote=posixpath.basename(files[0]), confidence=0.55)],
        properties={"firmbom:only_if_unowned": "true"})]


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


def _apk_signer(view, apk: str, signing: dict[str, Node]) -> dict[str, str]:
    from ..apk_signing import cert_facts, pkcs7_first_cert, signing_block_cert
    scheme = der = None
    n = signing.get(apk)
    if n is not None and n.size:
        try:
            with view.open(n) as f:
                found = signing_block_cert(f, n.size)
            if found:
                scheme, der = found
        except (OSError, struct.error, ValueError):
            pass
    v1 = signing.get(apk + "#v1")
    if der is None and v1 is not None and (v1.size or 0) < (1 << 20):
        der = pkcs7_first_cert(view.read(v1))
        scheme = "v1 (JAR)" if der else None
    facts = cert_facts(der) if der else None
    if not facts:
        return {}
    props = {"firmbom:apk_signing_scheme": scheme, "firmbom:apk_signer": facts["subject"][:300],
             "firmbom:apk_signer_sha256": facts["sha256"]}
    if facts.get("aosp_test_key"):
        props["firmbom:apk_signer_finding"] = "signed with an AOSP sample key (private key is public)"
    return props


MAX_LIST_CHARS = 4000  # a permission or component list in a property stops growing here
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
PERMISSION_TAGS = ("uses-permission", "uses-permission-sdk-23")


def _joined(items: list[str]) -> str:
    """Comma-separated items in order, stopping before the list would pass MAX_LIST_CHARS."""
    out: list[str] = []
    size = 0
    for item in items:
        if size + len(item) + 1 > MAX_LIST_CHARS:
            break
        out.append(item)
        size += len(item) + 1
    return ",".join(out)


def _manifest_props(elements) -> dict[str, str]:
    """Properties from a decoded manifest: SDK levels (numbers or codenames), requested permissions and the
    components that declare exported="true". Each is absent when the manifest does not carry it."""
    out: dict[str, str] = {}
    sdk: dict[str, object] = next((a for n, a in elements if n == "uses-sdk"), {})
    for prop, attr in (("firmbom:android_min_sdk", "minSdkVersion"), ("firmbom:android_target_sdk", "targetSdkVersion")):
        v = sdk.get(attr)
        if isinstance(v, bool):
            continue
        if (isinstance(v, int) and v > 0) or (isinstance(v, str) and v.strip()):
            out[prop] = str(v).strip()
    perms: dict[str, None] = {}  # insertion-ordered, without the quadratic look-up of a list
    exported: list[str] = []
    for n, a in elements:
        name = a.get("name")
        if n in PERMISSION_TAGS and isinstance(name, str) and name:
            perms[name] = None
        elif n in COMPONENT_TAGS and a.get("exported") is True and isinstance(name, str) and name:
            exported.append(f"{n}:{name}")
    if perms:
        out["firmbom:android_permissions"] = _joined(list(perms))
    if exported:
        out["firmbom:android_exported_components"] = _joined(exported)
    return out


def _apk(view, node: Node, signing: dict[str, Node] | None = None) -> Candidate | None:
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
        supplier=package_supplier(package),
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
        properties={**({"firmbom:label": label} if isinstance(label, str) and label else {}),
                    **_manifest_props(elements),
                    **(_apk_signer(view, apk, signing) if signing else {})},
        # package "android" is framework-res.apk, the platform itself: it joins the OS component (with the
        # platform signing key facts) instead of listing a second "android 14"
        group_key="os:android" if package == "android" else f"apk:{package}",
        owns_files=True,
    )


# --- AAB (protobuf manifests) ---------------------------------------------------------
# An App Bundle keeps one protobuf manifest per module (base/manifest/AndroidManifest.xml). The XmlNode tree
# (aapt2 Resources.proto): XmlNode.element = 1; XmlElement.name = 3, .attribute = 4, .child = 5;
# XmlAttribute.name = 2, .value = 3. Attributes given as compiled items (no string value) are not read.
AAB_MANIFEST = re.compile(r"\.aab/[^/]+/manifest/AndroidManifest\.xml$")
MAX_AAB_ELEMENTS = 20000
MAX_AAB_DEPTH = 64


def _proto_elements(data: bytes) -> list[tuple[str, dict[str, object]]]:
    """(element name, {attribute: value}) in document order from a protobuf XmlNode tree; "true"/"false" string
    values read as booleans, as the binary manifest's boolean attributes do."""
    out: list[tuple[str, dict[str, object]]] = []

    def walk(node: bytes, depth: int) -> None:
        if depth > MAX_AAB_DEPTH:
            raise ValueError("manifest nested too deeply")
        for el in protowire.message_fields(node, 1):
            if len(out) >= MAX_AAB_ELEMENTS:
                raise ValueError("manifest has too many elements")
            attrs: dict[str, object] = {}
            for a in protowire.message_fields(el, 4):
                name = (protowire.text_fields(a, 2) or [""])[0]
                values = protowire.text_fields(a, 3)
                value = values[0] if values else None
                if name and value is not None:
                    attrs[name] = {"true": True, "false": False}.get(value, value)
            out.append(((protowire.text_fields(el, 3) or [""])[0], attrs))
            for child in protowire.message_fields(el, 5):
                walk(child, depth + 1)

    walk(data, 0)
    return out


def _aab(view, node: Node) -> Candidate | None:
    elements = _proto_elements(view.read(node, 8 << 20))
    manifest = next((a for n, a in elements if n == "manifest"), None)
    if not manifest:
        return None
    package = manifest.get("package")
    if not isinstance(package, str) or not package:
        return None
    vname = manifest.get("versionName")
    bundle = node.path[: node.path.find(".aab/") + 4]
    return Candidate(
        name=package,
        version=vname if isinstance(vname, str) and vname else None,
        type="application",
        origin="unknown",
        purl_type="generic",
        namespace="android",
        files=[bundle],
        evidence=[Evidence(method="package-metadata:aab-manifest", detail="protobuf manifest of an app bundle module",
                           location=node.path, quote=f"package={package}", confidence=0.85)],
        properties=_manifest_props(elements),
        group_key=f"apk:{package}",
        owns_files=True,
    )


# --- XAPK (manifest.json beside the APKs) ---------------------------------------------
# The de facto XAPK layout: manifest.json at the root names package_name, version_name, version_code and
# split_apks ({"id", "file"}). It is not a published standard, so only these fields are read.
MAX_XAPK_SPLITS = 64


def _xapk(view, node: Node) -> Candidate | None:
    doc = json.loads(view.read(node, 1 << 20).decode("utf-8", "replace"))
    if not isinstance(doc, dict):
        return None
    package = doc.get("package_name")
    if not isinstance(package, str) or not package.strip():
        return None
    package = package.strip()
    vname = doc.get("version_name")
    vcode = doc.get("version_code")
    code = str(vcode).strip() if isinstance(vcode, (int, str)) and not isinstance(vcode, bool) else ""
    version = vname.strip() if isinstance(vname, str) and vname.strip() else (code or None)
    splits: list[str] = []
    for s in doc.get("split_apks") or []:
        if len(splits) >= MAX_XAPK_SPLITS:
            break
        sid = s.get("id") if isinstance(s, dict) else None
        if isinstance(sid, str) and sid.strip():
            splits.append(sid.strip())
    props: dict[str, str] = {}
    if code:
        props["firmbom:android_version_code"] = code
    if splits:
        props["firmbom:android_splits"] = _joined(splits)
    xapk = node.path[: node.path.find(".xapk/") + 5]
    return Candidate(
        name=package, version=version, type="application", origin="unknown", purl_type="generic",
        namespace="android", files=[xapk], owns_files=True, group_key=f"apk:{package}", properties=props,
        evidence=[Evidence(method="package-metadata:xapk-manifest", detail="manifest.json of an XAPK bundle",
                           location=node.path, quote=f"package_name={package}", confidence=0.85)],
    )


# --- APEX ----------------------------------------------------------------------------

def _apex(view, node: Node) -> Candidate | None:
    data = view.read(node, 1 << 20)
    if node.path.endswith(".json"):
        obj = json.loads(data.decode("utf-8", "replace"))
        if not isinstance(obj, dict):
            raise ValueError("APEX manifest is not a JSON object")
        name, version = obj.get("name"), obj.get("version")
    else:
        name, version = _apex_pb(data)
    if not isinstance(name, str) or not name:
        return None
    version_s = None if version is None else str(version)
    return Candidate(
        name=name,
        version=version_s,
        supplier=package_supplier(name),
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
    plain = re.sub(r"\s+", " ", re.sub(r"<[^<>]+>", " ", unwrapped))  # [^>] is quadratic on a run of "<"
    plain = plain.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">") \
        .replace("&amp;", "&")
    from ..licenses import detect_licenses  # the full licence-text rules (GPL or-later, OFL, ISC, MPL ...)

    out = detect_licenses(plain)
    if not out:
        low = plain.lower()
        out = [spdx for spdx, check in _LICENSE_CHECKS if check(low)]  # loose fallbacks (short notices)
    return out


_CID = r'(?:content-id|contentId)="([^"]{1,1024})"'
_CONTENT_OPEN = re.compile(r"<file-content(\s[^<>]{0,4096})>")
_NAME_OPEN = re.compile(r"<file-name([^<>]{0,4096})>")
_HEAD_OPEN = re.compile(r"(?i)<h[1-3](?:\s[^<>]{0,4096})?>")
_HEAD_CLOSE = re.compile(r"(?i)</h[1-3]>")


def notice_entries(text: str) -> list[tuple[str, str]]:
    """(listed path, licence text) pairs from NOTICE.xml (file-name / file-content) or NOTICE.html (headings)."""
    return [(p, body) for p, body, _lib, _cid in notice_records(text)]


def notice_records(text: str) -> list[tuple[str, str, str | None, str | None]]:
    """(listed path, licence text, build module ``lib`` attribute, content id). NOTICE.xml from the AOSP
    compliance tool writes ``<file-name contentId=".." lib="libfoo">/system/lib64/libfoo.so</file-name>``;
    older ones use ``content-id`` and no ``lib``."""
    entries: list[tuple[str, str, str | None, str | None]] = []
    contents = {}
    for m, body, _e in blocks(text, _CONTENT_OPEN, "</file-content>"):
        cid = re.search(_CID, m.group(1))
        if cid:
            contents[cid.group(1)] = body
    names = [(m, body, e) for m, body, e in blocks(text, _NAME_OPEN, "</file-name>")]
    if names:
        for i, (m, raw_path, m_end) in enumerate(names):
            path = raw_path.strip()
            cid = re.search(_CID, m.group(1))
            lib = re.search(r'\blib="([^"]{1,1024})"', m.group(1))
            if cid and cid.group(1) in contents:
                body = contents[cid.group(1)]
            else:
                end = names[i + 1][0].start() if i + 1 < len(names) else len(text)
                body = text[m_end:end]
            entries.append((path, body, lib.group(1).strip() if lib else None, cid.group(1) if cid else None))
        return entries
    heads = list(blocks(text, _HEAD_OPEN, _HEAD_CLOSE))
    for i, (m, head, h_end) in enumerate(heads):
        path = re.sub(r"<[^<>]{1,1024}>", "", head).strip()
        if "/" not in path and "." not in path:
            continue
        end = heads[i + 1][0].start() if i + 1 < len(heads) else len(text)
        entries.append((path, text[h_end:end], None, None))
    return entries


# reverse-DNS Android package / APEX names belong to their publisher's domain: the Android platform's own
# (``android.``, ``com.android.``, AOSP and Google Mainline) and Google's (``com.google.``) are Google's
_GOOGLE_PACKAGE = re.compile(r"^(?:android|com\.android|com\.google)(?:\.|$)")


def package_supplier(package: str | None) -> str | None:
    return "Google LLC" if package and _GOOGLE_PACKAGE.match(package) else None


_HEX_COMMIT = re.compile(r"[0-9a-f]{40}")
_TAG_PREFIX = re.compile(r"^(?:[A-Za-z][\w+.]*?[-_]|[vV])(?=\d)")
_UNDERSCORE_VERSION = re.compile(r"\d+(?:_\d+)+[a-z]?")
_DATE_VERSION = re.compile(r"(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])")  # YYYYMMDD releases


_GLUED_VERSION = re.compile(r"^(?P<name>[\w.+/-]+?)_v(?P<version>\d+(?:\.\d+)+[a-z]?)$")
# Top-level directories of the AOSP source tree: a module named by its project path ("frameworks/av",
# "system/core") or a licence-metadata module named after it ("frameworks_av_license") is the platform itself.
# external/ holds third-party projects and is not in the list.
AOSP_TREE = frozenset({
    "apps", "art", "bionic", "bootable", "build", "cts", "dalvik", "development", "device", "frameworks",
    "hardware", "inputmethods", "kernel", "libcore", "libnativehelper", "modules", "packages", "platform_testing",
    "prebuilts", "sdk", "system", "test", "toolchain", "tools", "wallpapers"})


def platform_module(lib: str) -> bool:
    """True for AOSP's own source projects and their licence modules (not third-party code under external/)."""
    if lib == "Android" or lib.startswith("Android "):
        return True
    if lib.endswith("_license"):
        return not lib.startswith("external_")
    return lib in AOSP_TREE or ("/" in lib and lib.split("/", 1)[0] in AOSP_TREE)


def upstream_name(lib: str) -> tuple[str, str | None]:
    """("bc", "gavinhoward/bc") for a GitHub-style owner/repo module; ("conscrypt", None) for
    "external_conscrypt_license"; otherwise (lib, None)."""
    if lib.startswith("external_") and lib.endswith("_license") and len(lib) > len("external__license"):
        return lib[len("external_"):-len("_license")], None
    if lib.count("/") == 1 and lib.split("/", 1)[0] not in AOSP_TREE and all(lib.split("/")):
        return lib.split("/", 1)[1], lib
    return lib, None


def module_identity(lib: str) -> tuple[str, str | None, str | None]:
    """(name, version, upstream commit) of a NOTICE module. Android 14+ writes third-party modules as
    ``<package>_v_<version>`` from the project's METADATA: ``anyhow_v_1.0.69``, ``curl_v_curl-8_0_1`` (a git
    tag), ``expat_v_R_2_5_0``, ``freetype_v_<sha1>`` (a commit, not a version)."""
    name, sep, raw = lib.rpartition("_v_")
    if not sep or not name or not any(ch.isdigit() for ch in raw):
        glued = _GLUED_VERSION.match(lib)  # "libpng_v1.6.39", "iptables_v1.8.7" (no second underscore)
        if glued:
            return glued.group("name"), glued.group("version"), None
        return lib, None, None
    if _HEX_COMMIT.fullmatch(raw):
        return name, None, raw
    v = raw
    for prefix in (name, name[3:] if name.lower().startswith("lib") else ""):
        if prefix and v.lower().startswith(prefix.lower()) and len(v) > len(prefix):
            v = v[len(prefix):].lstrip("-_.")  # the project's own name in its tag: libnl3_7_0, mksh-R59c
            break
    if not v[:1].isdigit():
        v = _TAG_PREFIX.sub("", v, count=1)
    if _UNDERSCORE_VERSION.fullmatch(v):
        v = v.replace("_", ".")  # tag spellings: curl-8_0_1, R_2_5_0
    if v.isdigit() and len(v) >= 7 and not _DATE_VERSION.fullmatch(v):
        return name, None, None  # a bug/change number or build id ("dynamic_depth_v_222429857"), not a release
    return name, v or None, None


# Build modules that install only AOSP-authored data (ringtones, permission/feature XML, key layouts,
# configuration: no version, Apache-2.0 or no licence) are platform resources, not software components of
# their own: their files join the android OS component, as do modules that install only AOSP interface
# libraries. Third-party data (fonts, hyphenation patterns, tzdata) keeps its own component and licence.
_CODE_PATH = re.compile(r"(?:/bin/|/xbin/|/lib(?:64)?/|\.(?:so|apk|apex|capex|jar|dex|odex|vdex|oat|art|ko)$)")


def _notices(view, root, notice_path: str, platform_data: list[str] | None = None,
             platform_licenses: list[str] | None = None) -> list[Candidate]:
    platform_licenses = platform_licenses if platform_licenses is not None else []
    node = node_at(root, notice_path)
    if node is None and root.prefix and notice_path.startswith(root.prefix + "/"):
        node = node_at(root, notice_path[len(root.prefix):])  # root already is that partition
    part = notice_path.lstrip("/").partition("/")[0]
    if node is None and part != "system" and _root_partition(root) == part:
        node = node_at(root, notice_path[len(part) + 1:])  # a separate vendor/product image: mounted at /<part>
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
    # One component per build module (``lib``); older notices without it: per licence text, named after
    # the first file. Notices describe what the platform build installed, so the module owns its files.
    # A file listed under several modules is a static link: its own module owns it, the others are
    # recorded as embedded in it. Each module's licences are those of all its texts.
    groups: dict[str, dict] = {}
    lic_cache: dict[str, list[str]] = {}
    by_path: dict[str, list[str]] = {}
    for path, body, lib, cid in notice_records(text)[:MAX_NOTICE_ENTRIES * 4]:
        path = "/" + path.lstrip("/")
        if not path.strip("/"):
            continue
        ck = cid or hashlib.sha1(body.encode("utf-8", "replace")).hexdigest()
        key = f"lib:{lib}" if lib else f"cid:{ck}"
        if not lib and path in by_path:
            continue  # without module names the first text speaks for the file
        g = groups.setdefault(key, {"name": lib or _stem(path), "files": [], "paths": [], "licenses": [],
                                    "static_files": [], "static_paths": []})
        if ck not in lic_cache:
            lic_cache[ck] = license_ids(body)
        for lc in lic_cache[ck]:
            if lc not in g["licenses"]:
                g["licenses"].append(lc)
        keys = by_path.setdefault(path, [])
        if key not in keys:
            keys.append(key)
    for path, keys in by_path.items():
        listed = _listed_file(view, root, path)
        owner = _file_owner(path, [groups[k]["name"] for k in keys])
        if len(keys) > MAX_STATIC_MODULES:  # a generated aggregate (linker.config.pb lists every module)
            keys = [k for k in keys if groups[k]["name"] == owner]
        for k in keys:
            g = groups[k]
            mine = g["name"] == owner
            g["paths" if mine else "static_paths"].append(path)
            if listed is not None:
                g["files" if mine else "static_files"].append(listed.path)
    out: list[Candidate] = []
    for key, g in list(groups.items())[:MAX_NOTICE_ENTRIES]:
        # Without a module name a licence text says nothing about which component a file belongs to
        # (one Apache-2.0 text covers hundreds of unrelated modules), so it does not make a component.
        if not key.startswith("lib:") or not (g["files"] or g["static_files"]):
            continue
        module = g["name"]
        if g["files"]:
            aosp_data = (not any(_CODE_PATH.search(f) for f in g["files"])
                         and set(g["licenses"]) <= {"Apache-2.0"} and module_identity(module)[1] is None)
            if platform_data is not None and (aosp_data or all(
                    AOSP_INTERFACE.match(posixpath.basename(f)) for f in g["files"])):
                # data only, or only libraries generated from AOSP interface definitions (vendor NOTICEs list
                # these under generated-source module names such as "android.hardware.foo-V1-ndk-source")
                platform_data.extend(g["files"])
                g["files"] = []
            elif platform_data is not None and platform_module(module):
                # AOSP's own packages and projects ("Android", "frameworks/av", "art_license"): the platform
                platform_data.extend(g["files"])
                platform_licenses.extend(x for x in g["licenses"] if x not in platform_licenses)
                g["files"] = []
        if platform_module(module) or _RUNTIME_MODULE.match(module) or _NOT_LINKED_CODE.search(module):
            g["static_files"] = []  # the platform's own code, the C/C++ runtime, interface definitions
        name, version, commit = module_identity(module)
        name, repo = upstream_name(name)
        lic = g["licenses"]
        props = {"firmbom:android_module": module}
        # a Rust crate (external/rust/crates/<crate>) installs as lib<crate>.dylib.so or .rlib
        crate = name not in _RUST_STD and any(_RUST_LIB.match(posixpath.basename(p)) for p in g["paths"])
        if repo:
            props["firmbom:upstream_repository"] = repo
        if commit:
            props["firmbom:upstream_commit"] = commit
        for files, paths, owns in ((g["files"], g["paths"], True), (g["static_files"], g["static_paths"], False)):
            if not files:
                continue
            detail = (f"build module {module} listed in {notice_path}" if owns else
                      f"build module {module} listed in {notice_path} for files another module built "
                      "(statically linked)")
            out.append(Candidate(
                name=name, version=version, supplier=package_supplier(name),  # AIDL/HIDL interface modules
                type="library" if name.startswith("lib") or ".so" in name else "application",
                origin=ORIGIN_OSS if lic else ORIGIN_UNKNOWN, licenses=lic,
                purl_type="cargo" if crate else "generic",
                files=files, owns_files=owns, group_key=f"android-module:{name}",
                evidence=[Evidence(method="android-notice", detail=detail,
                                   location=node.path, quote=", ".join(paths[:5])[:300],
                                   confidence=(0.8 if lic else 0.6) if owns else 0.7)],
                properties=dict(props),
            ))
    return out


MAX_STATIC_MODULES = 24
_RUST_LIB = re.compile(r"^lib[\w-]+\.(?:dylib\.so|rlib)$")
_RUST_STD = frozenset({"libstd", "libcore", "liballoc", "libtest", "libproc_macro", "std", "core", "alloc", "test",
                       "proc_macro"})  # the Rust toolchain's own libraries, not crates.io crates
# Toolchain runtimes and bionic: linked into nearly every binary, never a file's own module.
_RUNTIME_MODULE = re.compile(r"^(?:android_[\w.-]+|libc\+\+\w*|libcxx(?:abi)?|libunwind\w*|compiler-rt\w*"
                             r"|libclang_rt\w*|prebuilts/[\w/.-]+|bionic\w*|libc|libm|libdl|libgcc\w*)$")
# Build modules that are not separately linked software: AOSP interface definitions and their generated
# sources, header and source-list modules, and the init/VINTF files installed with a service.
_NOT_LINKED_CODE = re.compile(r"^android\.|(?:-api|_interface|-ndk-source|-source|_srcs|_sources\w*|headers|"
                              r"_enums|\.rc|\.xml|\.map)$")


def _file_owner(path: str, modules: list[str]) -> str:
    """The module that built ``path`` among those a NOTICE lists for it: the only one; else a third-party
    module whose name appears in the file name ("erofs-utils" for mkfs.erofs); else the first listed that
    is not a toolchain runtime (a platform JNI library listing the libxml2 it links stays the platform's)."""
    if len(modules) == 1:
        return modules[0]
    base = posixpath.basename(path).lower()
    stem = base.rsplit(".", 1)[0] if base.endswith((".so", ".apk", ".jar")) else base
    third = [m for m in modules if not platform_module(m) and not _RUNTIME_MODULE.match(m)]
    if any(platform_module(m) for m in modules):
        # the build module named after the file itself ("power.default" for power.default.so) is how
        # AOSP lists its own package's files: the platform package keeps them
        third = [m for m in third if m.lower() != stem]
    tokens = {w[3:] if w.startswith("lib") and len(w) > 5 else w for w in re.split(r"[-_.@]", base)}
    for m in third:
        name = upstream_name(module_identity(m)[0])[0].lower()
        word = re.split(r"[-_.]", name[3:] if name.startswith("lib") and len(name) > 5 else name)[0]
        if len(word) >= 3 and word in tokens:  # a whole word of the file name ("erofs" in mkfs.erofs)
            return m
    return next((m for m in modules if not _RUNTIME_MODULE.match(m)), modules[0])

_PARTITIONS = ("system", "system_ext", "product", "vendor", "odm", "vendor_dlkm", "odm_dlkm", "system_dlkm", "apex")


_PARTITION_IMAGE = re.compile(r"(system_ext|system_dlkm|vendor_dlkm|odm_dlkm|product|vendor|odm|system)(?:_[ab])?(?:\.img|\.raw|\.ext4|\.erofs)*")


def _root_partition(root) -> str | None:
    """The Android partition a filesystem root is, from the nearest image name on its path ("vendor.img",
    "product_a.img" inside super)."""
    for seg in reversed(root.label.lower().split("/")):
        m = _PARTITION_IMAGE.fullmatch(seg)
        if m:
            return m.group(1)
    return None


def _listed_file(view, root, path: str):
    """A NOTICE path ("/vendor/lib64/libx.so") as a file node: in this filesystem, or with the partition
    mount prefix removed in any filesystem (separate vendor.img, system-as-root layouts)."""
    tries = [path]
    first, _, rest = path.lstrip("/").partition("/")
    if first in _PARTITIONS and rest:
        tries.append("/" + rest)
    for r in [root] + [x for x in view.fs_roots if x is not root]:
        for p in tries:
            n = node_at(r, p)
            if n is not None and n.kind == "file":
                if p != path and r is not root and first not in r.label.lower() and len(view.fs_roots) > 1:
                    continue  # stripped path only counts in the filesystem that is that partition
                return n
    return None


def _stem(path: str) -> str:
    base = posixpath.basename(path) or path
    return re.sub(r"(\.so(\.\d+)*|\.apk|\.jar|\.apex|\.capex)$", "", base) or base
