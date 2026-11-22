"""Qt plugin metadata: Qt 5 binary JSON and Qt 6 CBOR."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.detectors.qt_plugins import plugin_metadata
from firmbom.scan import scan

from test_build_paths import _tar


def _qbjs(entries: dict[str, object]) -> bytes:
    """Qt 5 binary JSON object with latin-1 keys, latin-1 strings, bools and small ints."""
    data = b""
    offsets = []
    payload_base = 12  # entries start after the object header (size, flags, table offset)
    blobs = b""
    pending = []
    for k, v in entries.items():
        pending.append((k, v))
    # layout: header | entries | string payloads | table
    entry_bytes = []
    for k, v in pending:
        kb = k.encode("latin-1")
        key = struct.pack("<H", len(kb)) + kb + b"\0" * ((-(2 + len(kb))) % 4)
        entry_bytes.append((v, key))
    pos = payload_base
    layout = []
    for v, key in entry_bytes:
        layout.append(pos)
        pos += 4 + len(key)
    str_pos = pos
    for (v, key), at in zip(entry_bytes, layout):
        if isinstance(v, bool):
            h = 1 | (1 << 4) | (int(v) << 5)
        elif isinstance(v, int):
            h = 2 | (1 << 3) | (1 << 4) | (v << 5)
        else:
            sb = v.encode("latin-1")
            h = 3 | (1 << 3) | (1 << 4) | (str_pos + len(blobs)) << 5
            blobs += struct.pack("<H", len(sb)) + sb + b"\0" * ((-(2 + len(sb))) % 4)
        offsets.append(at)
        data += struct.pack("<I", h) + key
    table = len(data) + payload_base + len(blobs)
    body = data + blobs + b"".join(struct.pack("<I", o) for o in offsets)
    size = payload_base + len(body)
    obj = struct.pack("<III", size, 1 | (len(entries) << 1), table) + body
    return b"qbjs" + struct.pack("<I", 1) + obj


def _cbor_text(s: str) -> bytes:
    b = s.encode()
    return (bytes([0x60 | len(b)]) if len(b) < 24 else bytes([0x78, len(b)])) + b


def _qt6(iid: str, cls: str) -> bytes:
    m = bytes([0xA2]) + bytes([0x02]) + _cbor_text(iid) + bytes([0x03]) + _cbor_text(cls)
    return b"QTMETADATA !" + bytes([0, 6, 5, 0]) + m


QT5 = b"QTMETADATA  " + _qbjs({"IID": "org.qt-project.Qt.QImageIOHandlerFactoryInterface",
                                "className": "QGifPlugin", "debug": False, "version": 0x050C07})


def test_qt5_and_qt6_metadata():
    md = plugin_metadata(b"\x7fELF" + b"\0" * 100 + QT5 + b"\0" * 64)
    assert md["className"] == "QGifPlugin" and md["qt_version"] == "5.12.7" and md["debug"] is False
    md6 = plugin_metadata(b"\0" * 32 + _qt6("org.qt-project.Qt.QQmlEngineExtensionInterface", "QtQuick2Plugin"))
    assert (md6["IID"], md6["className"], md6["qt_version"]) == (
        "org.qt-project.Qt.QQmlEngineExtensionInterface", "QtQuick2Plugin", "6.5")
    assert plugin_metadata(b"QTMETADATA  garbage") is None


def _elf(payload: bytes) -> bytes:
    hdr = b"\x7fELF\x01\x01\x01" + b"\0" * 9 + struct.pack("<HHIIIIIHHHHHH", 3, 40, 1, 0, 0, 0, 0, 52, 0, 0, 40, 0, 0)
    return hdr + payload


def test_qt_own_plugin_is_qt(tmp_path: Path):
    other = b"QTMETADATA  " + _qbjs({"IID": "com.acme.ModuleInterface", "className": "AcmeNavPlugin",
                                     "version": 0x050C07})
    img = tmp_path / "hmi.tar"
    _tar(img, {"/usr/lib/qt5/plugins/imageformats/libqgif.so": _elf(QT5),
               "/opt/hmi/plugins/libacmenav.so": _elf(other)})
    r = scan(img, tmp_path / "w", isolate=False)
    qt = [c for c in r.components if c.name.lower() == "qt" and c.version == "5.12.7"]
    assert qt and any(f.endswith("libqgif.so") for f in qt[0].files)
    assert not any(f.endswith("libacmenav.so") for c in qt for f in c.files)
