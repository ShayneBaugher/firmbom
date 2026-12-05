"""XAPK manifest.json (analyze/detectors/android_meta.py _xapk): package, versions and split names. The bundles
are built in tmp_path with invented package names; the APKs inside are not needed for these rules."""

from __future__ import annotations

import json

from firmbom.analyze.detectors import android_meta as am
from test_pkgdb import run, scan_dir


def _manifest(tmp_path, body: bytes | str):
    data = body if isinstance(body, bytes) else body.encode()
    return run(am, scan_dir(tmp_path, {"Acme.xapk/manifest.json": data}))


def test_package_versions_and_splits(tmp_path):
    doc = {"xapk_version": 2, "package_name": "com.acme.app", "name": "Acme", "version_code": "42",
           "version_name": "4.2.0", "split_apks": [{"id": "base", "file": "base.apk"},
                                                   {"id": "config.arm64_v8a", "file": "c.apk"}]}
    (c,) = _manifest(tmp_path, json.dumps(doc))
    assert (c.name, c.version, c.namespace, c.type) == ("com.acme.app", "4.2.0", "android", "application")
    assert c.properties == {"firmbom:android_version_code": "42",
                            "firmbom:android_splits": "base,config.arm64_v8a"}
    assert c.files and c.files[0].endswith("Acme.xapk")


def test_version_code_stands_in_for_a_missing_version_name(tmp_path):
    (c,) = _manifest(tmp_path, json.dumps({"package_name": "com.acme.b", "version_code": 7}))
    assert (c.version, c.properties["firmbom:android_version_code"]) == ("7", "7")


def test_boolean_version_code_is_not_a_number(tmp_path):
    (c,) = _manifest(tmp_path, json.dumps({"package_name": "com.acme.c", "version_code": True}))
    assert c.version is None and "firmbom:android_version_code" not in c.properties


def test_unusable_splits_are_skipped(tmp_path):
    doc = {"package_name": "com.acme.d", "version_name": "1",
           "split_apks": ["base", {"file": "no-id.apk"}, {"id": "  "}, {"id": "ok"}, None]}
    (c,) = _manifest(tmp_path, json.dumps(doc))
    assert c.properties == {"firmbom:android_splits": "ok"}


def test_split_list_is_capped(tmp_path):
    from firmbom.analyze.detectors.android_meta import MAX_XAPK_SPLITS

    doc = {"package_name": "com.acme.e", "version_name": "1",
           "split_apks": [{"id": f"s{i}"} for i in range(MAX_XAPK_SPLITS + 20)]}
    (c,) = _manifest(tmp_path, json.dumps(doc))
    assert len(c.properties["firmbom:android_splits"].split(",")) == MAX_XAPK_SPLITS


def test_no_package_name_means_no_candidate(tmp_path):
    assert _manifest(tmp_path / "a", json.dumps({"name": "Acme"})) == []
    assert _manifest(tmp_path / "b", json.dumps({"package_name": "  "})) == []


def test_non_object_and_broken_json_add_nothing(tmp_path):
    assert _manifest(tmp_path / "a", "[1, 2]") == []
    assert _manifest(tmp_path / "b", "{not json") == []
