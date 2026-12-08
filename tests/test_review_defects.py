"""Regression tests for the defects confirmed by the 2026-12-07 review.

Each test states the correct behaviour. A test is marked ``xfail(strict=True)`` until its fix lands; the fix
removes the marker. ``REVIEW`` numbers refer to the "Fix first" list and the lower-severity list of the review.
"""

from __future__ import annotations

import io
import json
import struct
import tarfile
import time
from pathlib import Path

import pytest

from firmbom.analyze.signatures import get_database
from firmbom.credentials import accounts, findings_for
from firmbom.scan import scan, write_outputs
from firmbom.vulns.match import _cpe_affected
from firmbom.vulns.versions import cmp_generic

FIX = Path(__file__).parent / "fixtures" / "binfmt"


def _todo(n: str):
    return pytest.mark.xfail(strict=True, reason=f"review 2026-12-07 {n}: not fixed yet")


def _tar(path: Path, files: dict[str, bytes], mtime: int = 1700000000) -> Path:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            ti.mtime = mtime
            tf.addfile(ti, io.BytesIO(data))
    return path


def _binary(text: bytes, size: int = 8192, seed: int = 37) -> bytes:
    pad = bytes((i * seed + 11) % 256 | 0x80 for i in range(size))
    return pad[:1000] + b"\x00" + text + b"\x00" + pad[1000:]


def _opkg(pkgs: list[tuple[str, str, list[str]]]) -> dict[str, bytes]:
    status = b"".join(f"Package: {n}\nVersion: {v}\nStatus: install user installed\nArchitecture: mips\n\n".encode()
                      for n, v, _ in pkgs)
    out = {"/usr/lib/opkg/status": status,
           "/etc/os-release": b'NAME="OpenWrt"\nVERSION_ID="23.05.5"\nID="openwrt"\n'}
    for n, _, files in pkgs:
        out[f"/usr/lib/opkg/info/{n}.list"] = "".join(f + "\n" for f in files).encode()
    return out


def _scan(tmp_path: Path, files: dict[str, bytes], name: str = "rootfs.tar"):
    img = _tar(tmp_path / name, files)
    return scan(img, tmp_path / "work", isolate=False)


def _by(res, pred):
    return [c for c in res.components if pred(c)]


# ---- 1. version ordering -------------------------------------------------------------------------------------

@_todo("#1")
def test_openssl_letter_releases_are_after_the_release():
    assert cmp_generic("1.1.1a", "1.1.1") > 0
    assert cmp_generic("1.0.2c", "1.0.2") > 0
    assert cmp_generic("1.1.1c", "1.1.1t") < 0
    assert _cpe_affected("1.1.1c", "*", "*", "1.1.1", None, None, "1.1.1t")[0]


def test_real_pre_releases_stay_before_the_release():
    assert cmp_generic("1.0a1", "1.0") < 0
    assert cmp_generic("2.73rc3", "2.73") < 0
    assert cmp_generic("3.0.0-beta2", "3.0.0") < 0


@_todo("lower: pseudo-versions")
def test_snapshot_and_pseudo_versions_order_before_their_release():
    assert cmp_generic("1.2.4-0.20210101000000-abcdef123456", "1.2.4") < 0
    assert cmp_generic("1.0-SNAPSHOT", "1.0") < 0
    assert cmp_generic("2023c", "2023") > 0


@_todo("lower: NVD update field on a range end")
def test_range_end_with_update_field():
    # CVE-2015-3294: cpe dnsmasq:*:rc3 with versionEndIncluding 2.73 means "up to 2.73rc3"
    assert not _cpe_affected("2.73", "*", "rc3", None, None, "2.73", None)[0]
    assert _cpe_affected("2.72", "*", "rc3", None, None, "2.73", None)[0]


# ---- 2. borrowed versions, host hashes and licence files on embedded copies -------------------------------------

def _bundled_zlib(tmp_path: Path):
    files = _opkg([("zlib", "1.2.13-1", ["/usr/lib/libz.so.1.2.13"])])
    files["/usr/lib/libz.so.1.2.13"] = _binary(b"deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly and Mark Adler",
                                               seed=41)
    files["/usr/share/licenses/zlib/LICENSE"] = b"zlib License\nThis software is provided 'as-is'.\n"
    files["/opt/acme/lib/libacme.so.1"] = (FIX / "libzver.so.1").read_bytes()
    res = _scan(tmp_path, files)
    emb = _by(res, lambda c: c.name == "zlib" and any("libacme" in f for f in c.files))
    return res, emb


@_todo("#2")
def test_embedded_copy_does_not_borrow_the_system_release(tmp_path):
    res, emb = _bundled_zlib(tmp_path)
    assert emb, "the bundled zlib copy is reported"
    assert all(c.version != "1.2.13" for c in emb)


@_todo("#2")
def test_embedded_copy_has_no_host_file_hash_or_foreign_licence_file(tmp_path):
    res, emb = _bundled_zlib(tmp_path)
    for c in emb:
        assert not c.hashes, "an embedded copy is not its host file"
        assert "/usr/share/licenses/zlib" not in c.properties.get("firmbom:license_file", "")


# ---- 3. snapshot package versions ---------------------------------------------------------------------------

@_todo("#3")
def test_snapshot_package_version_uses_the_release_the_binary_states(tmp_path):
    files = _opkg([("wpad-mini", "2018-05-21-62566bc2-5", ["/usr/sbin/hostapd"])])
    files["/usr/sbin/hostapd"] = _binary(b"hostapd v2.7-devel\nUser space daemon for IEEE 802.11 AP management")
    res = _scan(tmp_path, files)
    c = _by(res, lambda c: c.name == "wpad-mini")[0]
    assert c.cpe and c.cpe.split(":")[5].startswith("2.7"), c.cpe


@_todo("lower: package/binary conflicts")
def test_package_database_and_binary_release_conflict_is_recorded(tmp_path):
    files = _opkg([("libmbedtls", "2.14.1-1", ["/usr/lib/libmbedcrypto.so.2.12.0"])])
    # as in IoTGoat: the library states its release only in its file name (no banner)
    files["/usr/lib/libmbedcrypto.so.2.12.0"] = _binary(b"mbedtls_ssl_init")
    res = _scan(tmp_path, files)
    seen = [c for c in res.components if any("libmbedcrypto" in f for f in c.files)
            and ("2.12.0" in (c.version or "") or any("2.12.0" in v for v in c.version_conflicts))]
    assert seen, [(c.name, c.version, c.version_conflicts) for c in res.components]


# ---- 6. hostile input ---------------------------------------------------------------------------------------

@_todo("#6")
def test_ar_member_with_negative_size_ends_quickly(tmp_path):
    hdr = b"evil.o/         0           0     0     100644  -60       `\n"
    assert len(hdr) == 60
    p = tmp_path / "neg.a"
    p.write_bytes(b"!<arch>\n" + hdr)
    from firmbom.extract.base import Limits
    t0 = time.monotonic()
    res = scan(p, tmp_path / "work", isolate=False, limits=Limits(container_timeout_s=20))
    assert time.monotonic() - t0 < 10
    assert not any("timed out" in x for x in res.stats.limits_hit)


@_todo("#12")
def test_cpio_after_zero_padding_is_still_extracted(tmp_path):
    def newc(name: str, data: bytes) -> bytes:
        def ent(n: str, d: bytes, mode: int) -> bytes:
            nb = n.encode() + b"\x00"
            h = b"070701" + b"".join(b"%08X" % x for x in (1, mode, 0, 0, 1, 0, len(d), 0, 0, 0, 0, len(nb), 0))
            out = h + nb
            out += b"\x00" * ((4 - len(out) % 4) % 4) + d
            return out + b"\x00" * ((4 - len(out) % 4) % 4)
        return ent(name, data, 0o100644) + ent("TRAILER!!!", b"", 0)
    blob = newc("first.txt", b"one\n") + b"\x00" * 8192 + newc("second.txt", b"two\n")
    p = tmp_path / "two.cpio"
    p.write_bytes(blob)
    res = scan(p, tmp_path / "work", isolate=False)
    paths = [n.path for n in res.nodes if n.kind == "file"] if hasattr(res, "nodes") else []
    if not paths:
        tree = tmp_path / "out"
        write_outputs(res, tree, ["tree"])
        paths = [json.loads(x)["path"] for x in (tree / "tree.jsonl").read_text(encoding="utf-8").splitlines()]
    assert any(x.endswith("second.txt") for x in paths), paths


# ---- 9, 10. signatures ----------------------------------------------------------------------------------------

def _hits(s: str) -> list[tuple[str, str | None]]:
    return [(h.sig, h.version) for h in get_database().scan([(0, s)])]


@_todo("#9")
@pytest.mark.parametrize("text,sig,version", [
    ("U-Boot 1.1.4 (Oct 10 2013 - 12:00:00)", "u_boot", "1.1.4"),
    ("U-Boot SPL 2021.01 (Jan 11 2021 - 18:11:43 +0000)", "u_boot", "2021.01"),
    ("Dropbear sshd v0.52", "dropbear", "0.52"),
    ("SSH-2.0-dropbear_0.46", "dropbear", "0.46"),
    ("BusyBox v1.01 (2013.05.20-09:44+0000) multi-call binary", "busybox", "1.01"),
    ("VxWorks5.5.1", "vxworks", "5.5.1"),
])
def test_old_banners_are_identified(text, sig, version):
    assert (sig, version) in _hits(text), _hits(text)


@_todo("#9")
def test_product_number_is_not_a_version():
    assert ("vxworks", "653") not in _hits("VxWorks 653 Platform 2.5")


@_todo("#9")
def test_build_requirement_is_not_a_copy():
    assert not [h for h in _hits("Compiled against libpng 1.6.37") if h[0] == "libpng"]


@_todo("#10")
@pytest.mark.parametrize("text", ["wolfSSL_CTX_new", "Huawei LiteOS", "SPIFFS_open"])
def test_one_string_does_not_satisfy_a_two_marker_rule(text):
    assert _hits(text) == []


# ---- 11, 12. pipeline honesty -----------------------------------------------------------------------------------

@_todo("#11")
def test_bad_vulnerability_database_fails_before_scanning(tmp_path, capsys):
    from firmbom.cli import main
    img = _tar(tmp_path / "r.tar", {"/etc/os-release": b"ID=x\n"})
    bad = tmp_path / "bad.sqlite"
    bad.write_bytes(b"not a database")
    rc = main(["scan", str(img), "-o", str(tmp_path / "out"), "--vulndb", str(bad), "--no-isolate"])
    assert rc == 2
    assert "Traceback" not in capsys.readouterr().err


@_todo("#12")
def test_detector_failure_changes_the_exit_code(tmp_path, monkeypatch):
    from firmbom.analyze import detectors as d
    from firmbom.cli import main
    real = d.detectors

    def boom(view, facts):
        raise RuntimeError("detector broke")
    monkeypatch.setattr(d, "detectors", lambda: real() + [("test.boom", boom)])
    img = _tar(tmp_path / "r.tar", {"/etc/os-release": b"ID=x\n"})
    rc = main(["scan", str(img), "-o", str(tmp_path / "out"), "--no-isolate", "-f", "json"])
    assert rc == 4


# ---- 14. document identity ----------------------------------------------------------------------------------------

@_todo("#14")
def test_serial_number_changes_with_content(tmp_path):
    files = _opkg([("foo", "1.0-1", ["/usr/bin/foo"])])
    files["/usr/bin/foo"] = _binary(b"foo")
    res = _scan(tmp_path, files)
    write_outputs(res, tmp_path / "o1", ["cyclonedx"])
    s1 = json.loads((tmp_path / "o1" / "sbom.cdx.json").read_text(encoding="utf-8"))["serialNumber"]
    foo = _by(res, lambda c: c.name == "foo")[0]
    foo.version = "9.9-1"
    write_outputs(res, tmp_path / "o2", ["cyclonedx"])
    s2 = json.loads((tmp_path / "o2" / "sbom.cdx.json").read_text(encoding="utf-8"))["serialNumber"]
    assert s1 != s2


@_todo("#14")
def test_directory_input_timestamp_is_not_the_epoch(tmp_path, monkeypatch):
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "os-release").write_text("ID=x\n")
    res = scan(root, tmp_path / "work", isolate=False)
    write_outputs(res, tmp_path / "o", ["cyclonedx"])
    doc = json.loads((tmp_path / "o" / "sbom.cdx.json").read_text(encoding="utf-8"))
    assert not doc["metadata"]["timestamp"].startswith("1970")


# ---- outputs --------------------------------------------------------------------------------------------------

def _os_scan(tmp_path):
    files = _opkg([("foo", "1.0-1", ["/usr/bin/foo"])])
    files["/usr/bin/foo"] = _binary(b"foo")
    res = _scan(tmp_path, files)
    write_outputs(res, tmp_path / "o", ["spdx", "cyclonedx"])
    return json.loads((tmp_path / "o" / "sbom.spdx.json").read_text(encoding="utf-8"))


@_todo("lower: SPDX purpose enum")
def test_spdx_operating_system_purpose_uses_the_schema_spelling(tmp_path):
    doc = _os_scan(tmp_path)
    purposes = {p.get("primaryPackagePurpose") for p in doc["packages"]}
    assert "OPERATING_SYSTEM" not in purposes


@_todo("lower: SPDX empty licence comment")
def test_spdx_has_no_empty_declared_comment(tmp_path):
    doc = _os_scan(tmp_path)
    assert not [p for p in doc["packages"] if p.get("licenseComments", "").strip() == "Declared:"]


@_todo("lower: CPE escaping")
def test_cpe_version_special_characters_are_escaped(tmp_path):
    files = _opkg([("dnsmasq", "2.90~rc1-1", ["/usr/sbin/dnsmasq"])])
    files["/usr/sbin/dnsmasq"] = _binary(b"dnsmasq-2.90~rc1")
    res = _scan(tmp_path, files)
    c = _by(res, lambda c: c.name == "dnsmasq")[0]
    assert c.cpe and "2.90\\~rc1" in c.cpe, c.cpe


# ---- identification from layout -----------------------------------------------------------------------------

@_todo("lower: kernel release from module directory")
def test_kernel_release_from_module_directory(tmp_path):
    files = {"/lib/modules/4.9.152/fixmod.ko": (FIX / "fixmod.ko").read_bytes(),
             "/etc/os-release": b"ID=x\n"}
    res = _scan(tmp_path, files)
    k = _by(res, lambda c: c.cpe and ":linux_kernel:" in c.cpe)
    assert k and k[0].version and k[0].version.startswith("4.9.152"), [(c.name, c.version) for c in k]


# ---- credentials ------------------------------------------------------------------------------------------------

@_todo("lower: empty shell field")
def test_empty_shell_field_is_a_login_shell():
    accts = accounts("root::0:0:root:/root:\n", None)
    assert accts[0]["login"]
    assert any("empty password" in f["issue"] for f in findings_for("/", accts))


# ---- licences -------------------------------------------------------------------------------------------------------

_GPL2_TERMS = (Path(__file__).parent / "data" / "licenses" / "GPL-2.0.txt")


@_todo("lower: GPL-only texts")
@pytest.mark.skipif(not _GPL2_TERMS.exists(), reason="licence text fixture missing")
def test_gpl2_full_text_is_gpl2_only():
    from firmbom.analyze.licenses import detect_licenses
    assert detect_licenses(_GPL2_TERMS.read_text(encoding="utf-8")) == ["GPL-2.0-only"]
