"""Qt plugin metadata (``.qtmetadata`` / ``qt_pluginMetaData``).

Every Qt plugin embeds ``QTMETADATA`` followed by its metadata:
- Qt 5: ``"QTMETADATA  "`` then Qt binary JSON (``qbjs``, version 1): an object with IID, className, debug,
  MetaData and ``version`` = QT_VERSION the plugin was built with (0x050c07 = 5.12.7).
- Qt 6: ``"QTMETADATA !"`` then {u8 format version, u8 Qt major, u8 Qt minor, u8 arch requirements} and a CBOR
  map with integer keys (2 = IID, 3 = className, 4 = MetaData, 5 = URI).

A plugin Qt itself ships (IID in ``org.qt-project.``, class name ``Q...``) is a file of Qt at that version.
Anyone else's plugin was only built against it and keeps whatever identity the rest of the analysis gives it.
"""

from __future__ import annotations

import re
import struct

from ...model import Candidate, Evidence
from ._util import item

MAX_READ = 64 << 20
_PLUGIN_PATH = re.compile(r"(?i)/(?:plugins|qml|imports)/|plugin[^/]*\.(?:so|dll|dylib)(?:\.[\d.]+)?$")
# Qt's own plugins: class names (QGifPlugin, QtQuick2Plugin, QmlSettingsPlugin), plugin file names
# (libqgif, libqtmedia_audioengine) or the QML module directory of a Qt module (qml/QtQuick/..., qml/Qt/labs)
_QT_CLASS = re.compile(r"^(?:Q[A-Z]|Qt[A-Z0-9]|Qml[A-Z])\w*$")
_QT_FILE = re.compile(r"(?:^|/)libqt?[a-z0-9_]+\.(?:so|dylib)(?:\.[\d.]+)?$|(?:^|/)q[a-z0-9_]+d?\.dll$")
_QT_QML_DIR = re.compile(r"/(?:qml|imports)/(?:Qt[\w.]*|Enginio)/")
QBJS_TYPES = {0: "null", 1: "bool", 2: "double", 3: "string", 4: "array", 5: "object"}


def parse_qbjs(buf: bytes, pos: int) -> dict[str, object] | None:
    """Top-level object of a Qt 5 binary JSON document at ``pos`` (strings, bools, ints/doubles)."""
    if buf[pos:pos + 4] != b"qbjs" or len(buf) < pos + 20:
        return None
    base = pos + 8
    size, flags, table = struct.unpack_from("<III", buf, base)
    if not flags & 1 or size > 1 << 20 or base + size > len(buf) or table > size:
        return None
    n = flags >> 1
    if n > 256 or base + table + 4 * n > len(buf):
        return None
    out: dict[str, object] = {}
    for i in range(n):
        off = struct.unpack_from("<I", buf, base + table + 4 * i)[0]
        e = base + off
        if off + 8 > size:
            return None
        h = struct.unpack_from("<I", buf, e)[0]
        typ, latin_or_int, latin_key, value = h & 7, (h >> 3) & 1, (h >> 4) & 1, h >> 5
        if latin_key:
            klen = struct.unpack_from("<H", buf, e + 4)[0]
            key = buf[e + 6:e + 6 + klen].decode("latin-1")
        else:
            klen = struct.unpack_from("<I", buf, e + 4)[0]
            key = buf[e + 8:e + 8 + 2 * klen].decode("utf-16-le", "replace")
        if typ == 1:
            out[key] = bool(value)
        elif typ == 2:
            if latin_or_int:
                out[key] = value - (1 << 27) if value & (1 << 26) else value
            elif base + value + 8 <= len(buf):
                out[key] = struct.unpack_from("<d", buf, base + value)[0]
        elif typ == 3 and base + value + 4 <= len(buf):
            if latin_or_int:
                slen = struct.unpack_from("<H", buf, base + value)[0]
                out[key] = buf[base + value + 2:base + value + 2 + slen].decode("latin-1")
            else:
                slen = struct.unpack_from("<I", buf, base + value)[0]
                out[key] = buf[base + value + 4:base + value + 4 + 2 * min(slen, 4096)].decode("utf-16-le", "replace")
    return out


def _cbor_head(buf: bytes, i: int) -> tuple[int, int, int] | None:
    if i >= len(buf):
        return None
    b = buf[i]
    major, info = b >> 5, b & 31
    if info < 24:
        return major, info, i + 1
    width = {24: 1, 25: 2, 26: 4, 27: 8}.get(info)
    if width is None or i + 1 + width > len(buf):
        return None
    return major, int.from_bytes(buf[i + 1:i + 1 + width], "big"), i + 1 + width


def parse_qt6(buf: bytes, pos: int) -> dict[str, object] | None:
    """Header and top-level text/int entries of a Qt 6 plugin metadata block at ``pos`` ("QTMETADATA !")."""
    hdr = buf[pos + 12:pos + 16]
    if len(hdr) < 4 or hdr[1] < 6:
        return None
    out: dict[str, object] = {"qt_major": hdr[1], "qt_minor": hdr[2]}
    h = _cbor_head(buf, pos + 16)
    if h is None or h[0] != 5 or h[1] > 64:
        return out
    i = h[2]
    names = {2: "IID", 3: "className", 5: "URI"}
    for _ in range(h[1]):
        k = _cbor_head(buf, i)
        if k is None or k[0] != 0:
            break
        v = _cbor_head(buf, k[2])
        if v is None:
            break
        if v[0] == 3:  # text string
            out[names.get(k[1], str(k[1]))] = buf[v[2]:v[2] + v[1]].decode("utf-8", "replace")
            i = v[2] + v[1]
        elif v[0] in (0, 7):  # unsigned int / simple value
            i = v[2]
        else:
            break  # nested MetaData map: the identity fields come before it
    return out


def plugin_metadata(data: bytes) -> dict[str, object] | None:
    pos = data.find(b"QTMETADATA ")
    while pos != -1:
        if data[pos + 11:pos + 12] == b" ":
            q = data.find(b"qbjs", pos + 12, pos + 64)
            md = parse_qbjs(data, q) if q != -1 else None
            if md and isinstance(md.get("version"), int):
                v = md["version"]
                md["qt_version"] = f"{v >> 16}.{(v >> 8) & 0xFF}.{v & 0xFF}"
                return md
        elif data[pos + 11:pos + 12] == b"!":
            md = parse_qt6(data, pos)
            if md:
                md["qt_version"] = f"{md['qt_major']}.{md['qt_minor']}"
                return md
        pos = data.find(b"QTMETADATA ", pos + 11)
    return None


def detect_qt_plugins(view, facts) -> list[Candidate]:
    from ..rules.index import get_database
    sig = get_database().signatures.get("qt")
    out: list[Candidate] = []
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt not in ("elf", "pe", "macho") or not any(_PLUGIN_PATH.search(n.path) for n in nodes):
                continue
            if (node.size or 0) > MAX_READ:
                continue
            try:
                data = view.read(node, MAX_READ)
            except OSError:
                continue
            md = plugin_metadata(data)
            if not md:
                continue
            iid, cls, ver = str(md.get("IID") or ""), str(md.get("className") or ""), str(md["qt_version"])
            files = [n.path for n in nodes]
            quote = f"IID={iid} className={cls} QT_VERSION={ver}"
            own = _QT_CLASS.match(cls) or any(_QT_FILE.search(n.path) or _QT_QML_DIR.search(n.path) for n in nodes)
            if iid.startswith("org.qt-project.") and own:
                out.append(Candidate(
                    name=sig.name if sig else "qt", version=ver, type="framework",
                    supplier=sig.supplier if sig else "The Qt Company", origin=sig.origin if sig else "open-source",
                    licenses=[sig.license] if sig and sig.license else [], purl_type=(sig.purl_type if sig else None) or "generic",
                    cpe=sig.cpe if sig else "qt:qt", files=files, owns_files=True, group_key="sig:qt",
                    evidence=[Evidence("binary:qt-plugin-metadata", f"Qt's own plugin {cls}", node.path, quote, 0.9)],
                    properties={"firmbom:qt_plugins": cls}))
    return out


DETECTORS = [detect_qt_plugins]
