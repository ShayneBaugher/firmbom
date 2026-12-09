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

def test_openssl_letter_releases_are_after_the_release():
    assert cmp_generic("1.1.1a", "1.1.1") > 0
    assert cmp_generic("1.0.2c", "1.0.2") > 0
    assert cmp_generic("1.1.1c", "1.1.1t") < 0
    assert _cpe_affected("1.1.1c", "*", "*", "1.1.1", None, None, "1.1.1t")[0]


def test_real_pre_releases_stay_before_the_release():
    assert cmp_generic("1.0a1", "1.0") < 0
    assert cmp_generic("2.73rc3", "2.73") < 0
    assert cmp_generic("3.0.0-beta2", "3.0.0") < 0


def test_snapshot_and_pseudo_versions_order_before_their_release():
    assert cmp_generic("1.2.4-0.20210101000000-abcdef123456", "1.2.4") < 0
    assert cmp_generic("1.0-SNAPSHOT", "1.0") < 0
    assert cmp_generic("2023c", "2023") > 0


def _vulndb(tmp_path: Path, items: list[dict], osv: dict[str, dict] | None = None):
    import lzma
    import zipfile
    from firmbom.vulns.db import build, open_db
    nvd = tmp_path / "nvd.json.xz"
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"cve_items": items}, f)
    osv_paths = []
    if osv:
        p = tmp_path / "osv.zip"
        with zipfile.ZipFile(p, "w") as z:
            for name, rec in osv.items():
                z.writestr(name, json.dumps(rec))
        osv_paths = [p]
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd], osv=osv_paths)
    return open_db(db)


def _nvd_item(cid: str, nodes: list[dict], operator: str | None = None, v2: float | None = None,
              v3: float | None = 7.5) -> dict:
    metrics = {}
    if v3 is not None:
        metrics["cvssMetricV31"] = [{"type": "Primary", "cvssData": {"baseScore": v3, "vectorString": "CVSS:3.1/x"}}]
    if v2 is not None:
        metrics["cvssMetricV2"] = [{"type": "Primary", "cvssData": {"baseScore": v2, "vectorString": "AV:N/AC:L/Au:N/C:C/I:C/A:C"}}]
    conf = {"nodes": nodes}
    if operator:
        conf["operator"] = operator
    return {"id": cid, "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "acme"}],
            "metrics": metrics, "configurations": [conf]}


def _acmelib(end: str = "2.0") -> dict:
    return {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:acmelib:*:*:*:*:*:*:*:*",
                                             "versionEndExcluding": end}]}


def test_cvss_v2_only_rating_uses_v2_bands(tmp_path):
    from firmbom.vulns.match import Subject, match_all
    con = _vulndb(tmp_path, [_nvd_item("CVE-2099-2001", [_acmelib()], v2=9.3, v3=None)])
    r = match_all(con, [Subject("a", "acmelib", "1.0", None, "cpe:2.3:a:acme:acmelib:1.0:*:*:*:*:*:*:*")])
    f = r["findings"][0]
    assert f["severity"] == "high" and f["score"] == 9.3, f  # v2 has no "critical"
    assert f["vector"].startswith("AV:N") and "v2" in f["rating_source"]


def test_and_configuration_platform_is_honoured(tmp_path):
    from firmbom.vulns.match import Subject, match_all
    windows = {"operator": "OR", "cpeMatch": [{"vulnerable": False,
                                                "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}
    con = _vulndb(tmp_path, [_nvd_item("CVE-2099-2002", [_acmelib(), windows], operator="AND"),
                             _nvd_item("CVE-2099-2003", [_acmelib()])])
    lib = Subject("a", "acmelib", "1.0", None, "cpe:2.3:a:acme:acmelib:1.0:*:*:*:*:*:*:*")
    kernel = Subject("k", "linux_kernel", "6.1.1", None, "cpe:2.3:o:linux:linux_kernel:6.1.1:*:*:*:*:*:*:*")
    # the platform check is an applicability check run with "all" (firmbom.applic.checks.environment); the image's
    # operating system is what the scan recorded
    from firmbom.applic.model import Facts
    linux = Facts(platform={"os": {"linux"}})
    r = match_all(con, [lib, kernel], applicability="all", facts=linux)
    an = {f["id"]: (f.get("analysis") or {}) for f in r["findings"] if f["component"] == "a"}
    assert an["CVE-2099-2002"].get("justification") == "requires_environment", an
    assert "windows" in an["CVE-2099-2002"]["detail"]
    assert not an["CVE-2099-2003"]
    # the default checks do not look at the platform
    r0 = match_all(con, [lib, kernel], facts=linux)
    assert all(not (f.get("analysis") or {}) for f in r0["findings"] if f["component"] == "a")
    # an image whose operating system is unknown keeps the finding
    r2 = match_all(con, [lib], applicability="all")
    assert all(not f.get("analysis") for f in r2["findings"])


def test_alpine_unlisted_cve_is_not_assumed_fixed(tmp_path):
    from firmbom.vulns.match import Subject, match_all
    rec = {"id": "ALPINE-CVE-2099-2004", "upstream": ["CVE-2099-2004"],
           "affected": [{"package": {"name": "acmelib", "ecosystem": "Alpine:v3.19"},
                         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0-r1"}]}]}]}
    con = _vulndb(tmp_path, [_nvd_item("CVE-2099-2004", [_acmelib()]), _nvd_item("CVE-2099-2005", [_acmelib()])],
                  {"ALPINE-CVE-2099-2004.json": rec})
    s = Subject("p", "acmelib", "1.0-r1", "pkg:apk/alpine/acmelib@1.0-r1?arch=x86_64",
                "cpe:2.3:a:acme:acmelib:1.0:*:*:*:*:*:*:*", upstream_version="1.0")
    r = match_all(con, [s], os_id="alpine", os_version="3.19.1")
    ids = {f["id"] for f in r["findings"]}
    assert ids == {"CVE-2099-2005"}, ids  # 2004: Alpine fixed it in 1.0-r1; 2005: Alpine does not list it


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


def test_embedded_copy_does_not_borrow_the_system_release(tmp_path):
    res, emb = _bundled_zlib(tmp_path)
    assert emb, "the bundled zlib copy is reported"
    assert all(c.version != "1.2.13" for c in emb)


def test_embedded_copy_has_no_host_file_hash_or_foreign_licence_file(tmp_path):
    res, emb = _bundled_zlib(tmp_path)
    for c in emb:
        assert not c.hashes, "an embedded copy is not its host file"
        assert "/usr/share/licenses/zlib" not in c.properties.get("firmbom:license_file", "")


# ---- 3. snapshot package versions ---------------------------------------------------------------------------

def test_snapshot_package_version_uses_the_release_the_binary_states(tmp_path):
    files = _opkg([("wpad-mini", "2018-05-21-62566bc2-5", ["/usr/sbin/hostapd"])])
    files["/usr/sbin/hostapd"] = _binary(b"hostapd v2.7-devel\nUser space daemon for IEEE 802.11 AP management")
    res = _scan(tmp_path, files)
    c = _by(res, lambda c: c.name == "wpad-mini")[0]
    assert c.cpe and c.cpe.split(":")[5].startswith("2.7"), c.cpe


def test_package_database_and_binary_release_conflict_is_recorded(tmp_path):
    files = _opkg([("libmbedtls", "2.14.1-1", ["/usr/lib/libmbedcrypto.so.2.12.0"])])
    # as in IoTGoat: the library states its release only in its file name (no banner)
    files["/usr/lib/libmbedcrypto.so.2.12.0"] = _binary(b"mbedtls_ssl_init")
    res = _scan(tmp_path, files)
    seen = [c for c in res.components if any("libmbedcrypto" in f for f in c.files)
            and ("2.12.0" in (c.version or "") or any("2.12.0" in v for v in c.version_conflicts))]
    assert seen, [(c.name, c.version, c.version_conflicts) for c in res.components]


# ---- 6. hostile input ---------------------------------------------------------------------------------------

def _uefi_section(typ: int, body: bytes) -> bytes:
    if len(body) + 4 < 0xFFFFFF:
        return struct.pack("<I", (len(body) + 4) | (typ << 24)) + body
    return struct.pack("<II", 0xFFFFFF | (typ << 24), len(body) + 8) + body  # extended (large) section header


def _uefi_lzma_wrap(stream: bytes) -> bytes:
    import lzma
    import uuid
    from firmbom.extract.handlers import uefi
    guid = uuid.UUID(uefi.GUID_LZMA).bytes_le
    payload = lzma.compress(stream, format=lzma.FORMAT_ALONE)
    body = guid + struct.pack("<HH", 24, uefi.GUIDED_PROCESSING_REQUIRED) + payload
    return _uefi_section(uefi.SEC_GUID_DEFINED, body)


def test_nested_uefi_sections_have_a_total_budget():
    from firmbom.extract.handlers import uefi
    level = _uefi_section(uefi.SEC_RAW, bytes(48 << 20))  # 48 MiB of zeros: a few KiB compressed
    for _ in range(3):  # each level holds the one below three times: 27 x 48 MiB if nothing stops it
        one = _uefi_lzma_wrap(level)
        pad = (-len(one)) % 4
        level = (one + b"\x00" * pad) * 3
    t0 = time.time()
    with pytest.raises(uefi.UefiError, match="budget"):
        uefi.parse_sections(level)
    assert time.time() - t0 < 30


def _ctx(tmp_path: Path, timeout: float = 60.0):
    from firmbom.extract.base import BlobStore, ExtractContext, Limits
    lim = Limits(container_timeout_s=timeout, max_entries_per_container=1_000_000)
    return ExtractContext(BlobStore(tmp_path / "blobs"), lim, tmp_path, deadline=time.monotonic() + timeout)


def test_many_duplicate_names_are_linear(tmp_path):
    c = _ctx(tmp_path)
    t0 = time.time()
    for _ in range(20000):
        c.add_symlink("a", "target")
    assert len(c.entries) == 20000 and "a~20000" in c.entries
    assert time.time() - t0 < 15


def test_zip_symlink_member_is_not_read_whole(tmp_path):
    import stat as st
    import tracemalloc
    import zipfile
    from firmbom.extract.base import Match
    from firmbom.extract.registry import by_name
    p = tmp_path / "acme.zip"
    zi = zipfile.ZipInfo("link")
    zi.external_attr = (st.S_IFLNK | 0o777) << 16
    zi.compress_type = zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(zi, bytes(64 << 20), compresslevel=9)
    c = _ctx(tmp_path)
    tracemalloc.start()
    try:
        by_name("zip").extract(p, 0, p.stat().st_size, c, Match("zip", 0, None, "zip"))
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert "link" in c.entries and peak < 16 << 20, peak >> 20


def test_sparse_intel_hex_is_not_gap_filled_into_a_huge_segment(tmp_path):
    from firmbom.extract.base import Match
    from firmbom.extract.registry import by_name

    def rec(addr, data, rtype=0):
        raw = bytes([len(data), (addr >> 8) & 0xFF, addr & 0xFF, rtype]) + data
        return b":" + (raw + bytes([(-sum(raw)) & 0xFF])).hex().upper().encode() + b"\n"

    lines, addr = [], 0
    for _ in range(500):  # one byte every 0xFFF0 bytes
        lines += [rec(0, struct.pack(">H", addr >> 16), 4), rec(addr & 0xFFFF, b"\xaa")]
        addr += 0xFFF0
    p = tmp_path / "acme.hex"
    p.write_bytes(b"".join(lines) + b":00000001FF\n")
    c = _ctx(tmp_path)
    by_name("intel-hex").extract(p, 0, p.stat().st_size, c, Match("intel-hex", 0, None, "intel-hex"))
    assert c.bytes_written < 1 << 20, c.bytes_written


def test_trx_probe_does_not_checksum_a_huge_claimed_length(tmp_path):
    from firmbom.extract.registry import by_name
    size = 64 << 20
    p = tmp_path / "acme.trx"
    with open(p, "wb") as f:
        f.write(b"HDR0" + struct.pack("<IIHH", size, 0, 0, 1) + struct.pack("<3I", 28, 0, 0))
        f.truncate(size + 4096)
    h = by_name("trx")
    with open(p, "rb") as f:
        t0 = time.perf_counter()
        for _ in range(20):
            h.probe(f, 0, size + 4096)
        assert (time.perf_counter() - t0) / 20 < 0.02


def test_gzip_bomb_decodes_in_bounded_steps():
    import gzip
    import tracemalloc
    from firmbom.extract.handlers import compression as C
    bomb = gzip.compress(bytes(256 << 20), compresslevel=9)  # ~250 KB that inflates to 256 MiB
    tracemalloc.start()
    try:
        s = C._Stream(io.BufferedReader(io.BytesIO(bomb), 1 << 18), lambda: __import__("zlib").decompressobj(31),
                      multi=True)
        total, buf = 0, bytearray(1 << 20)
        while n := s.readinto(buf):
            total += n
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert total == 256 << 20 and s.eof
    assert peak < 32 << 20, f"peak {peak >> 20} MiB"


def test_concatenated_tiny_gzip_members_all_decode():
    import gzip
    from firmbom.extract.handlers import compression as C
    data = b"".join(gzip.compress(f"acme-{i}\n".encode()) for i in range(5))
    s = C._Stream(io.BufferedReader(io.BytesIO(data), 1 << 18), lambda: __import__("zlib").decompressobj(31),
                  multi=True)
    out = bytearray()
    buf = bytearray(4096)
    while n := s.readinto(buf):
        out += buf[:n]
    assert bytes(out) == b"".join(f"acme-{i}\n".encode() for i in range(5))
    assert s.consumed == len(data)


def test_lzma_header_cannot_choose_a_huge_dictionary():
    import lzma
    from firmbom.extract.handlers import compression as C
    good = lzma.compress(b"acme" * 2000, format=lzma.FORMAT_ALONE)
    hostile = good[:1] + struct.pack("<I", 0xFFFFFFFF) + good[5:]  # 4 GiB dictionary
    with pytest.raises(lzma.LZMAError):
        C._lzma_alone().decompress(hostile)
    assert C._probe_decompress(io.BytesIO(hostile), 0, C._lzma_alone, need=16) is None
    assert C._probe_decompress(io.BytesIO(good), 0, C._lzma_alone, need=16) is not None


def test_uefi_lzma_dictionary_is_bounded_by_its_output():
    import lzma
    from firmbom.extract.handlers import uefi
    data = lzma.compress(b"acme" * 100, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1,
                                                                             "dict_size": 1 << 30}])
    assert uefi._lzma_alone(data, False) == b"acme" * 100

def test_ar_member_with_negative_size_ends_quickly(tmp_path):
    hdr = b"evil.o/         0           0     0     100644  -60       `\n"
    assert len(hdr) == 60
    p = tmp_path / "neg.a"
    p.write_bytes(b"!<arch>\n" + hdr)
    from firmbom.extract.base import Limits
    t0 = time.monotonic()
    res = scan(p, tmp_path / "work", isolate=False, limits=Limits(container_timeout_s=20))
    assert time.monotonic() - t0 < 10
    assert not any("timed out" in x for x in res.tree.stats.limits_hit)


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


def test_product_number_is_not_a_version():
    assert ("vxworks", "653") not in _hits("VxWorks 653 Platform 2.5")


def test_build_requirement_is_not_a_copy():
    assert not [h for h in _hits("Compiled against libpng 1.6.37") if h[0] == "libpng"]


@pytest.mark.parametrize("text", ["wolfSSL_CTX_new", "Huawei LiteOS", "SPIFFS_open"])
def test_one_string_does_not_satisfy_a_two_marker_rule(text):
    assert _hits(text) == []


# ---- 11, 12. pipeline honesty -----------------------------------------------------------------------------------

def test_bad_vulnerability_database_fails_before_scanning(tmp_path, capsys):
    from firmbom.cli import main
    img = _tar(tmp_path / "r.tar", {"/etc/os-release": b"ID=x\n"})
    bad = tmp_path / "bad.sqlite"
    bad.write_bytes(b"not a database")
    rc = main(["scan", str(img), "-o", str(tmp_path / "out"), "--vulndb", str(bad), "--no-isolate"])
    assert rc == 2
    assert "Traceback" not in capsys.readouterr().err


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


def test_spdx_operating_system_purpose_uses_the_schema_spelling(tmp_path):
    doc = _os_scan(tmp_path)
    purposes = {p.get("primaryPackagePurpose") for p in doc["packages"]}
    assert "OPERATING_SYSTEM" not in purposes


def test_spdx_has_no_empty_declared_comment(tmp_path):
    doc = _os_scan(tmp_path)
    assert not [p for p in doc["packages"] if p.get("licenseComments", "").strip() == "Declared:"]


def test_cpio_without_trailer_is_partial_in_every_output(tmp_path):
    from firmbom.cli import main

    def newc(name: bytes, data: bytes, mode: int = 0o100644) -> bytes:
        nm = name + b"\x00"
        hdr = b"070701" + b"".join(b"%08X" % v for v in (1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nm), 0))
        out = hdr + nm
        out += b"\x00" * ((-len(out)) % 4) + data
        return out + b"\x00" * ((-len(out)) % 4)

    img = tmp_path / "acme.cpio"
    img.write_bytes(newc(b"etc/acme.conf", b"x=1\n") + newc(b"etc/more", b"y\n") + b"garbage!" * 8)
    out = tmp_path / "out"
    assert main(["scan", str(img), "-o", str(out), "-f", "json", "cyclonedx", "spdx"]) == 4
    doc = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    assert doc["info"]["scan_status"] == "partial"
    assert any("TRAILER" in w for i in doc["images"] for w in i.get("warnings", []))
    cdx = (out / "sbom.cdx.json").read_text(encoding="utf-8")
    spdx = json.loads((out / "sbom.spdx.json").read_text(encoding="utf-8"))
    assert "partial" in cdx and "partial" in spdx["creationInfo"]["comment"]


def test_html_report_placeholder_in_image_name_is_not_substituted(tmp_path):
    from firmbom.output.report import to_html
    res = _scan(tmp_path, {"/etc/os-release": b"ID=acme\n"}, name="fw__DATA____SUB__.tar")
    page = to_html(res)
    h1 = page[page.index("<h1>"):page.index("</h1>")]
    assert "__DATA__" in h1 and "__SUB__" in h1 and "{" not in h1, h1
    assert page.count('<script id="data"') == 1


def test_cpe_version_special_characters_are_escaped(tmp_path):
    files = _opkg([("dnsmasq", "2.90~rc1-1", ["/usr/sbin/dnsmasq"])])
    files["/usr/sbin/dnsmasq"] = _binary(b"dnsmasq-2.90~rc1")
    res = _scan(tmp_path, files)
    c = _by(res, lambda c: c.name == "dnsmasq")[0]
    assert c.cpe and "2.90\\~rc1" in c.cpe, c.cpe


# ---- identification from layout -----------------------------------------------------------------------------

def test_kernel_release_from_module_directory(tmp_path):
    files = {"/lib/modules/4.9.152/fixmod.ko": (FIX / "fixmod.ko").read_bytes(),
             "/etc/os-release": b"ID=x\n"}
    res = _scan(tmp_path, files)
    k = _by(res, lambda c: c.name == "linux_kernel" and c.cpe and ":linux_kernel:" in c.cpe)
    assert k and k[0].version and k[0].version.startswith("4.9.152"), [(c.name, c.version) for c in k]


# ---- credentials ------------------------------------------------------------------------------------------------

def test_empty_shell_field_is_a_login_shell():
    accts = accounts("root::0:0:root:/root:\n", None)
    assert accts[0]["login"]
    assert any("empty password" in f["issue"] for f in findings_for("/", accts))


# ---- licences -------------------------------------------------------------------------------------------------------

_GPL2_TERMS = (Path(__file__).parent / "data" / "licenses" / "GPL-2.0.txt")


@pytest.mark.skipif(not _GPL2_TERMS.exists(), reason="licence text fixture missing")
def test_gpl2_full_text_is_gpl2_only():
    from firmbom.analyze.licenses import detect_licenses
    assert detect_licenses(_GPL2_TERMS.read_text(encoding="utf-8")) == ["GPL-2.0-only"]


@pytest.mark.skipif(not _GPL2_TERMS.exists(), reason="licence text fixture missing")
def test_gpl_terms_without_their_heading_are_not_or_later():
    from firmbom.analyze.licenses import detect_licenses
    text = _GPL2_TERMS.read_text(encoding="utf-8")
    body = text[text.index("0. This License applies"):]  # a copy that lost the preamble and heading
    assert detect_licenses("GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991\n" + body) == ["GPL-2.0-only"]
    notice = "This program is free software; you can redistribute it under the terms of the GNU General Public " \
             "License as published by the Free Software Foundation; either version 2 of the License, or (at your " \
             "option) any later version.\n\n"
    assert detect_licenses(notice + text) == ["GPL-2.0-or-later"]


def test_compound_licence_keeps_its_known_part():
    from firmbom.output.licenses import normalize
    assert normalize("GPL-2.0+ & Custom Vendor Licence")[0] == "GPL-2.0-or-later AND LicenseRef-Custom-Vendor-Licence"
    assert normalize("GPLv2 or later and some words")[0].startswith("LicenseRef-")  # prose stays one reference


def test_embedded_copy_is_nested_not_a_dependency(tmp_path):
    from firmbom.output.cyclonedx import to_cyclonedx
    res, emb = _bundled_zlib(tmp_path)
    doc = to_cyclonedx(res.components, res.root, res.dependencies, {})
    host = next(c for c in doc["components"] if any(k.get("name") == "zlib" for k in c.get("components", [])))
    zref = next(k["bom-ref"] for k in host["components"] if k["name"] == "zlib")
    assert zref not in {c["bom-ref"] for c in doc["components"]}  # nested only
    deps = {d["ref"]: d.get("dependsOn", []) for d in doc["dependencies"]}
    assert zref not in deps[host["bom-ref"]]


def test_linking_exceptions_keep_the_components_own_obligations():
    from firmbom.compliance import classify
    assert classify("GPL-2.0-only WITH Linux-syscall-note")[0] == "weak-copyleft"  # a kernel is not permissive


def test_a_failed_overview_makes_the_scan_partial(tmp_path, monkeypatch):
    import tarfile

    from firmbom import secrets
    from firmbom.cli import main

    def boom(view):
        raise RuntimeError("acme overview fault")

    monkeypatch.setattr(secrets, "overview", boom)
    src = tmp_path / "acme.conf"
    src.write_bytes(b"x=1\n")
    img = tmp_path / "acme.tar"
    with tarfile.open(img, "w") as t:
        t.add(src, arcname="etc/acme.conf")
    out = tmp_path / "out"
    assert main(["scan", str(img), "-o", str(out), "-f", "json"]) == 4
    doc = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    assert doc["info"]["scan_status"] == "partial"
    assert any(e["where"] == "secrets overview" for e in doc["errors"])
