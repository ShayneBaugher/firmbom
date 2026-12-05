"""Android bundles: the protobuf wire reader, AAB module manifests (decoded from protobuf XmlNode trees), and
XAPK and APKS containers that hold ordinary APKs. Every document is built in code from invented names."""

from __future__ import annotations

import io
import zipfile

import pytest

from firmbom.analyze import protowire
from firmbom.analyze.detectors import android_meta as am
from test_apk_manifest_props import _apk, _manifest_bytes
from test_pkgdb import run, scan_dir


# --- protobuf encoders (tests only) -------------------------------------------------------

def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _ld(num: int, payload: bytes) -> bytes:
    return _varint(num << 3 | 2) + _varint(len(payload)) + payload


def _text(num: int, s: str) -> bytes:
    return _ld(num, s.encode())


def _xml_element(name: str, attrs: list[tuple[str, str]], children: list[bytes]) -> bytes:
    body = _text(3, name)
    for an, av in attrs:
        body += _ld(4, _text(2, an) + _text(3, av))
    for child in children:
        body += _ld(5, _ld(1, child))  # XmlNode.element
    return body


def _aab_manifest() -> bytes:
    activity = _xml_element("activity", [("name", "com.acme.Main"), ("exported", "true")], [])
    perm = _xml_element("uses-permission", [("name", "android.permission.CAMERA")], [])
    app = _xml_element("application", [], [activity])
    root = _xml_element("manifest", [("package", "acme.bundle"), ("versionName", "3.1.0")], [perm, app])
    return _ld(1, root)  # XmlNode.element of the root


# --- protowire ----------------------------------------------------------------------------

def test_fields_of_each_wire_type():
    msg = _varint(1 << 3) + _varint(300) + _text(2, "ab") + _varint(3 << 3 | 1) + bytes(8) \
        + _varint(4 << 3 | 5) + bytes(4)
    assert protowire.fields(msg) == [(1, 0, 300), (2, 2, b"ab"), (3, 1, bytes(8)), (4, 5, bytes(4))]


def test_text_and_message_helpers_keep_order_and_skip_other_types():
    msg = _text(1, "x") + _varint(1 << 3) + _varint(9) + _text(1, "y") + _ld(2, b"\x08\x01")
    assert protowire.text_fields(msg, 1) == ["x", "y"]
    assert protowire.message_fields(msg, 2) == [b"\x08\x01"]


@pytest.mark.parametrize("data", [
    b"\x08",                                  # varint with no value
    b"\x08" + b"\x80" * 10 + b"\x01",         # varint longer than ten bytes
    _varint(1 << 3 | 2) + _varint(9) + b"ab",  # length-delimited field past the end
    _varint(1 << 3 | 1) + bytes(4),           # fixed 64-bit field past the end
    _varint(1 << 3 | 5) + bytes(2),           # fixed 32-bit field past the end
    _varint(1 << 3 | 3),                      # group start: refused
    _varint(0 << 3) + _varint(1),             # field number 0
])
def test_malformed_messages_are_refused(data):
    with pytest.raises(ValueError):
        protowire.fields(data)


def test_field_count_is_capped(monkeypatch):
    monkeypatch.setattr(protowire, "MAX_FIELDS", 3)
    with pytest.raises(ValueError, match="too many fields"):
        protowire.fields(_varint(1 << 3) + _varint(1) + _varint(1 << 3) + _varint(2)
                         + _varint(1 << 3) + _varint(3) + _varint(1 << 3) + _varint(4))


# --- AAB -----------------------------------------------------------------------------------

def test_aab_module_manifest_gives_package_version_permissions_and_exports(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("BundleConfig.pb", b"\x0a\x00")
        zf.writestr("base/manifest/AndroidManifest.xml", _aab_manifest())
        zf.writestr("base/dex/classes.dex", b"dex\n035\x00")
    cands = run(am, scan_dir(tmp_path, {"Acme.aab": buf.getvalue()}))
    (c,) = [c for c in cands if c.name == "acme.bundle"]
    assert (c.version, c.namespace, c.type) == ("3.1.0", "android", "application")
    assert c.properties["firmbom:android_permissions"] == "android.permission.CAMERA"
    assert c.properties["firmbom:android_exported_components"] == "activity:com.acme.Main"
    assert c.files and c.files[0].endswith("Acme.aab")


def test_aab_with_a_damaged_manifest_adds_nothing(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("base/manifest/AndroidManifest.xml", b"\x0a\x7f\x01")
    assert [c for c in run(am, scan_dir(tmp_path, {"Bad.aab": buf.getvalue()})) if c.namespace == "android"] == []


def test_aab_manifest_without_a_package_is_not_named(tmp_path):
    root = _ld(1, _xml_element("manifest", [("versionName", "1.0")], []))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("base/manifest/AndroidManifest.xml", root)
    assert run(am, scan_dir(tmp_path, {"Nopkg.aab": buf.getvalue()})) == []


def test_deep_manifest_is_refused_not_walked_forever():
    node = _xml_element("manifest", [("package", "acme.deep")], [])
    for _ in range(am.MAX_AAB_DEPTH + 3):
        node = _xml_element("x", [], [node])
    with pytest.raises(ValueError, match="nested too deeply"):
        am._proto_elements(_ld(1, node))


# --- XAPK and APKS ---------------------------------------------------------------------------

def test_xapk_bundle_yields_the_package_from_its_apk(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", '{"package_name": "acme.app", "version_name": "1.2.0"}')
        zf.writestr("acme.app.apk", _apk(_manifest_bytes()))
    cands = run(am, scan_dir(tmp_path, {"Acme.xapk": buf.getvalue()}))
    assert "acme.app" in [c.name for c in cands]


def test_apks_split_set_yields_the_package_from_each_split(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("toc.pb", b"\x0a\x00")
        zf.writestr("splits/base-master.apk", _apk(_manifest_bytes()))
        zf.writestr("splits/base-arm64_v8a.apk", _apk(_manifest_bytes()))
    cands = run(am, scan_dir(tmp_path, {"Acme.apks": buf.getvalue()}))
    assert [c.name for c in cands].count("acme.app") == 2  # one candidate per split; composition merges them


def test_attribute_fields_beyond_name_and_value_are_skipped():
    # aapt2 Resources.proto: XmlAttribute.name = 2, .value = 3, .source = 4, .resource_id = 5, .compiled_item = 6.
    # A compiled item (here an invented Item body) carries no string value, so the attribute reads as absent.
    attr = _text(2, "minSdkVersion") + _ld(4, _varint(1 << 3) + _varint(3)) + _varint(5 << 3) + _varint(0x0101020C) \
        + _ld(6, _varint(1 << 3) + _varint(24))
    el = _text(3, "uses-sdk") + _ld(4, attr)
    root = _text(3, "manifest") + _ld(4, _text(2, "package") + _text(3, "acme.ids")) + _ld(5, _ld(1, el))
    assert am._proto_elements(_ld(1, root)) == [("manifest", {"package": "acme.ids"}), ("uses-sdk", {})]
