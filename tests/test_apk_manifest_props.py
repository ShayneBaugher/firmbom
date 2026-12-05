"""APK manifest properties (analyze/detectors/android_meta.py): SDK levels, requested permissions and exported
components decoded from binary AndroidManifest.xml. Documents are built in code from invented names."""

from __future__ import annotations

import io
import zipfile

from firmbom.analyze.detectors import android_meta as am
from test_android_meta_more import _doc, _element, _pool
from test_pkgdb import run, scan_dir

TYPE_STRING, TYPE_INT_DEC, TYPE_INT_BOOLEAN = 0x03, 0x10, 0x12
NONE = 0xFFFFFFFF
STRINGS = ["manifest", "package", "versionName", "versionCode", "uses-sdk", "minSdkVersion", "targetSdkVersion",
           "uses-permission", "name", "application", "activity", "exported", "service", "android.permission.INTERNET",
           "com.acme.Main", "com.acme.Hidden", "com.acme.Sync", "acme.app", "1.2.0", "U"]
S = {s: i for i, s in enumerate(STRINGS)}


def _str(attr: str, value: str):
    return (S[attr], NONE, TYPE_STRING, S[value])


def _int(attr: str, value: int):
    return (S[attr], NONE, TYPE_INT_DEC, value)


def _bool(attr: str, value: bool):
    return (S[attr], NONE, TYPE_INT_BOOLEAN, 1 if value else 0)


def _manifest_bytes(extra_sdk: list | None = None, target: tuple | None = None) -> bytes:
    sdk_attrs = [_int("minSdkVersion", 24), target or _int("targetSdkVersion", 34)] if extra_sdk is None else extra_sdk
    els = [
        _element(S["manifest"], [_str("package", "acme.app"), _str("versionName", "1.2.0"), _int("versionCode", 12)]),
        _element(S["uses-sdk"], sdk_attrs),
        _element(S["uses-permission"], [_str("name", "android.permission.INTERNET")]),
        _element(S["uses-permission"], [_str("name", "android.permission.INTERNET")]),  # repeated: kept once
        _element(S["application"], []),
        _element(S["activity"], [_str("name", "com.acme.Main"), _bool("exported", True)]),
        _element(S["activity"], [_str("name", "com.acme.Hidden"), _bool("exported", False)]),
        _element(S["service"], [_str("name", "com.acme.Sync"), _bool("exported", True)]),
    ]
    return _doc(_pool(STRINGS, utf8=True), *els)


def _apk(manifest: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
    return buf.getvalue()


def _props(tmp_path, manifest: bytes) -> dict:
    cands = run(am, scan_dir(tmp_path, {"Acme.apk": _apk(manifest)}))
    (c,) = [c for c in cands if c.name == "acme.app"]
    return c.properties


def test_sdk_levels_permissions_and_exported_components(tmp_path):
    props = _props(tmp_path, _manifest_bytes())
    assert props["firmbom:android_min_sdk"] == "24"
    assert props["firmbom:android_target_sdk"] == "34"
    assert props["firmbom:android_permissions"] == "android.permission.INTERNET"
    assert props["firmbom:android_exported_components"] == "activity:com.acme.Main,service:com.acme.Sync"


def test_codename_target_sdk_is_kept_as_text(tmp_path):
    props = _props(tmp_path / "code", _manifest_bytes(extra_sdk=[_int("minSdkVersion", 33),
                                                                _str("targetSdkVersion", "U")]))
    assert props["firmbom:android_target_sdk"] == "U"


def test_missing_sdk_element_adds_no_sdk_properties(tmp_path):
    props = _props(tmp_path / "nosdk", _manifest_bytes(extra_sdk=[]))
    assert "firmbom:android_min_sdk" not in props
    assert "firmbom:android_target_sdk" not in props


def test_boolean_sdk_and_zero_levels_are_ignored():
    els = [("uses-sdk", {"minSdkVersion": True, "targetSdkVersion": 0})]
    assert am._manifest_props(els) == {}


def test_unnamed_permissions_and_components_are_ignored():
    els = [("uses-permission", {}), ("uses-permission", {"name": ""}),
           ("activity", {"name": "com.acme.X", "exported": "true"}),   # text "true" is not the boolean
           ("provider", {"name": "com.acme.P", "exported": True}), ("activity", {"exported": True})]
    assert am._manifest_props(els) == {"firmbom:android_exported_components": "provider:com.acme.P"}


def test_list_properties_stop_before_the_length_cap():
    names = [f"android.permission.P{i:04d}" for i in range(400)]
    els = [("uses-permission", {"name": n}) for n in names]
    value = am._manifest_props(els)["firmbom:android_permissions"]
    assert len(value) <= am.MAX_LIST_CHARS
    assert value.split(",") == names[:len(value.split(","))]  # a prefix, in order
