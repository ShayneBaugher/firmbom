"""Android zip packages (and3_zip.py): APK signing blocks, APEX manifests, fastboot packages."""

from __future__ import annotations

import hashlib
import io
import struct
import zipfile
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import and3_zip as az

FX = Path(__file__).parent / "fixtures" / "and3"


def _scan(tmp_path: Path, data: bytes, name: str = "app.apk"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def _info(tree):
    return tree.nodes[0].meta["format_info"]


def test_v2_v3_rsa_block_is_read_and_verified(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_rsa_v2v3.apk").read_bytes())
    root = tree.nodes[0]
    assert root.fmt == "zip" and _info(tree)["archive_kind"] == "apk"
    sig = _info(tree)["apk_signing"]
    assert sig["schemes"] == ["v2", "v3"]
    assert [p["name"] for p in sig["pairs"]] == ["v2", "v3", "verity-padding"]
    v2, v3 = sig["signers"]
    assert v2["signature_algorithms"] == ["rsa-pkcs1-sha256"] and v3["min_sdk"] == 24
    for s in (v2, v3):
        assert s["checks"] == {"signature": "verified", "key_matches_certificate": "verified",
                               "content_digest": "verified"}
        assert s["certificates"][0]["subject"] == "CN=Acme Test,O=Acme"
    members = {n.path.rsplit("/", 1)[-1]: n for n in tree.nodes}
    der = tree.blob_path(members["v2-signer0-cert0.der"]).read_bytes()
    assert hashlib.sha256(der).hexdigest() == v2["certificates"][0]["sha256"]
    assert "res.txt" in members and not root.meta.get("warnings")


def test_ec_v3_only(tmp_path):
    sig = _info(_scan(tmp_path, (FX / "acme_ec_v3.apk").read_bytes()))["apk_signing"]
    assert sig["schemes"] == ["v3"]
    assert sig["signers"][0]["signature_algorithms"] == ["ecdsa-sha256"]
    assert sig["signers"][0]["checks"]["signature"] == "verified"


def test_changed_entry_breaks_the_content_digest(tmp_path):
    data = bytearray((FX / "acme_rsa_v2v3.apk").read_bytes())
    at = bytes(data).find(b"Acme sample resource")
    data[at] ^= 0x20
    tree = _scan(tmp_path, bytes(data))
    for s in _info(tree)["apk_signing"]["signers"]:
        assert s["checks"]["content_digest"] == "MISMATCH" and s["checks"]["signature"] == "verified"
    assert any("changed after signing" in w for w in tree.nodes[0].meta["warnings"])


def test_changed_signature_is_named(tmp_path):
    data = bytearray((FX / "acme_rsa_v2v3.apk").read_bytes())
    start, _ = az.find_block(io.BytesIO(bytes(data)), az._eocd(io.BytesIO(bytes(data)), len(data))[2])
    sig_at = bytes(data).find(b"\x03\x01\x00\x00", start)  # algorithm 0x0103 (rsa-pkcs1-sha256) in a signature entry
    assert sig_at > 0
    data[sig_at + 20] ^= 0xFF
    tree = _scan(tmp_path, bytes(data))
    results = {s["checks"]["signature"] for s in _info(tree)["apk_signing"]["signers"]}
    assert "MISMATCH" in results


def test_plain_zip_and_hostile_footers_are_ordinary_zips(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", "x")
    tree = _scan(tmp_path / "a", buf.getvalue())
    assert tree.nodes[0].fmt == "zip" and "apk_signing" not in _info(tree)
    # a footer that claims a block of 1 << 40 bytes before the central directory
    good = bytearray((FX / "acme_rsa_v2v3.apk").read_bytes())
    e = az._eocd(io.BytesIO(bytes(good)), len(good))
    cd = e[2]
    good[cd - 24:cd - 16] = struct.pack("<Q", 1 << 40)
    tree = _scan(tmp_path / "b", bytes(good))
    assert tree.nodes[0].fmt == "zip" and "apk_signing" not in _info(tree)
    # a block whose pair length runs past the block: the block is named, no signer is invented
    bad = bytearray((FX / "acme_rsa_v2v3.apk").read_bytes())
    start, _ = az.find_block(io.BytesIO(bytes(bad)), az._eocd(io.BytesIO(bytes(bad)), len(bad))[2])
    bad[start + 8:start + 16] = struct.pack("<Q", 1 << 30)
    sig = _info(_scan(tmp_path / "c", bytes(bad)))["apk_signing"]
    assert sig["signers"] == [] and "error" in sig


def test_truncated_signed_apk_is_not_claimed(tmp_path):
    data = (FX / "acme_rsa_v2v3.apk").read_bytes()
    tree = _scan(tmp_path, data[:len(data) - 40])
    assert "apk_signing" not in _info(tree)


def _pb_manifest() -> bytes:
    name, vname = b"com.acme.apex.media", b"5.1"
    return b"\x0a" + bytes([len(name)]) + name + b"\x10\x05" + b"\x2a" + bytes([len(vname)]) + vname \
        + b"\x3a\x09libfoo.so" + b"\x42\x0alibdeps.so"


def test_apex_manifest_and_capex(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("apex_manifest.pb", _pb_manifest())
        z.writestr("apex_payload.img", b"\x00" * 64)
        z.writestr("apex_pubkey", b"key bytes")
    apex = _info(_scan(tmp_path / "a", buf.getvalue(), "m.apex"))["apex"]
    assert apex["kind"] == "apex" and apex["name"] == "com.acme.apex.media" and apex["version"] == 5
    assert apex["version_name"] == "5.1" and apex["provide_native_libs"] == ["libfoo.so"]
    assert apex["require_native_libs"] == ["libdeps.so"]
    assert apex["pubkey_sha256"] == hashlib.sha256(b"key bytes").hexdigest()
    cap = io.BytesIO()
    with zipfile.ZipFile(cap, "w") as z:
        z.writestr("apex_manifest.pb", _pb_manifest())
        z.writestr("original_apex", buf.getvalue())
    tree = _scan(tmp_path / "b", cap.getvalue(), "m.capex")
    assert _info(tree)["apex"]["kind"] == "capex"
    assert any(n.path.endswith("original_apex") and n.fmt == "zip" for n in tree.nodes)


def test_damaged_manifest_does_not_fail_the_archive(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("apex_manifest.pb", b"\x0a\xff\xff\xff\xff\x0f")
        z.writestr("apex_payload.img", b"\x00" * 64)
    tree = _scan(tmp_path, buf.getvalue(), "m.apex")
    assert _info(tree)["apex"]["manifest"] == "unreadable"


def test_fastboot_factory_and_flashall(tmp_path):
    info = b"board=acme\nrequire board=acme1|acme2\nrequire version-bootloader=1.2|1.3\n# note\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("android-info.txt", info)
        z.writestr("boot.img", b"x" * 10)
        z.writestr("system.img", b"y" * 10)
    fb = _info(_scan(tmp_path / "a", buf.getvalue(), "flashall.zip"))["fastboot"]
    assert fb["kind"] == "flashall" and fb["images"] == ["boot.img", "system.img"]
    assert fb["android_info"]["require-board"] == ["acme1", "acme2"]
    assert fb["android_info"]["require-version-bootloader"] == ["1.2", "1.3"]
    fac = io.BytesIO()
    with zipfile.ZipFile(fac, "w") as z:
        z.writestr("android-info.txt", info)
        z.writestr("flash-all.sh", "fastboot flashall")
        z.writestr("image-acme-1.zip", buf.getvalue())
    fb = _info(_scan(tmp_path / "b", fac.getvalue(), "factory.zip"))["fastboot"]
    assert fb["kind"] == "factory-images" and fb["scripts"] == ["flash-all.sh"]
    assert fb["inner_archives"] == ["image-acme-1.zip"]


def test_ota_metadata_full_and_incremental(tmp_path):
    full = ("ota-type=AB\nota-required-cache=0\nota-streaming-property-files=payload.bin:69:1000,metadata:1:2\n"
            "post-build=acme/ivi/ivi:14/AP1/123:userdebug/test-keys\npost-timestamp=1700000000\n"
            "post-security-patch-level=2026-11-05\n")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("META-INF/com/android/metadata", full)
        z.writestr("payload.bin", b"CrAU" + b"\x00" * 20)
    ota = _info(_scan(tmp_path / "a", buf.getvalue(), "ota.zip"))["ota_package"]
    assert ota["incremental"] is False and ota["ota-type"] == "AB" and ota["post-timestamp"] == "1700000000"
    assert ota["property_files"] == ["ota-streaming-property-files"] and ota["payload"] is True
    assert "ota-streaming-property-files" not in ota
    inc = full + "pre-build=acme/ivi/ivi:14/AP1/100:userdebug/test-keys\npre-device=ivi_a,ivi_b\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("META-INF/com/android/metadata", inc)
    ota = _info(_scan(tmp_path / "b", buf.getvalue(), "inc.zip"))["ota_package"]
    assert ota["incremental"] is True and ota["pre-build"].endswith("AP1/100:userdebug/test-keys")
    assert ota["pre_devices"] == ["ivi_a", "ivi_b"]


def test_random_bytes_are_not_matched():
    import os
    h = az.AndroidZip()
    data = os.urandom(5000)
    assert h.probe(io.BytesIO(data), 0, len(data)) is None
