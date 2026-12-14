"""Identity rules whose mistakes surface as false vulnerability matches."""

from types import SimpleNamespace

from firmbom.analyze.detectors.build_paths import vendored_dirs
from firmbom.analyze.detectors.signature_scan import _wanted
from firmbom.compose.compose import _cpe_by_name, _note_upstream, names_match
from firmbom.vulns.match import Finding, remediation


def _pkg(name, src=None, version=None, **props):
    p = {"firmbom:source_package": src} if src else {}
    p.update(props)
    return SimpleNamespace(name=name, other_names=set(), properties=p, version=version, files=set())


def test_language_module_package_is_not_the_interpreter():
    assert not names_match("python", _pkg("python3-acmeclient", "python3-acmeclient_2.32.4.bb"))
    assert not names_match("perl", _pkg("perl-acme", "perl-acme_1.0.bb"))
    assert names_match("python", _pkg("python3-core", "python3_3.12.4.bb"))  # the interpreter's own split
    assert names_match("sudo", _pkg("sudo-lib", "sudo_1.9.17p2.bb"))


def test_disagreeing_sighting_does_not_set_the_upstream_release():
    p = _pkg("libacme-2.0-0", version="1:2.78.6-r0")
    _note_upstream(p, "2.0")
    assert "firmbom:upstream_version" not in p.properties
    _note_upstream(p, "2.78.6")
    assert p.properties["firmbom:upstream_version"] == "2.78.6"
    q = _pkg("acmetool")
    _note_upstream(q, "1.4")
    assert q.properties["firmbom:upstream_version"] == "1.4"


def test_out_of_tree_module_is_not_the_kernel():
    oot = _pkg("kmod-acme8192", version="v5.6.4_35685.20191108", **{"firmbom:vermagic": "5.10.110 SMP mod_unload"})
    assert _cpe_by_name(oot) is None
    intree = _pkg("kmod-acme-nf", version="5.10.110-1", **{"firmbom:vermagic": "5.10.110 SMP mod_unload"})
    assert _cpe_by_name(intree) == "linux:linux_kernel"
    # found in the binaries, out of tree, no release of its own: not a versionless copy of the kernel
    bare = _pkg("kmod-acmewifi", **{"firmbom:vermagic": "5.10.110 SMP mod_unload"})
    assert _cpe_by_name(bare) is None
    assert _cpe_by_name(_pkg("kmod-acme-usb", version="5.10.110-1")) == "linux:linux_kernel"  # a kmod package


def test_rust_crate_paths_are_not_c_projects():
    crate = b"\x00/usr/src/debug/python3-acme/42.0.5/cargo_home/bitbake/openssl-0.10.63/src/asn1.rs\x00"
    assert not vendored_dirs(crate, {"openssl"})
    c_tree = b"\x00/build/acme/third_party/openssl-1.1.1w/crypto/mem.c\x00"
    assert {h[1:3] for h in vendored_dirs(c_tree, {"openssl"})} == {("openssl", "1.1.1w")}


def test_python_bytecode_is_not_scanned_for_signatures():
    assert not _wanted(SimpleNamespace(fmt=None, path="rootfs/usr/lib/acme/backend.cpython-312.pyc", size=9000))
    assert _wanted(SimpleNamespace(fmt="elf", path="rootfs/usr/lib/libacme.so", size=9000))


def test_remediation_stays_on_the_release_branch():
    def f(i, fixed, sev="high"):
        return Finding(id=i, component="k", name="linux_kernel", version="5.10.110", source="nvd", fixed=fixed,
                       severity=sev)
    (r,) = remediation([f("CVE-1", "5.10.200"), f("CVE-2", "5.10.261", "critical"), f("CVE-3", "7.4-rc4"),
                        f("CVE-4", None)])
    assert r["upgrade_to"] == "5.10.261" and r["newer_branch_only"] == 1 and r["without_fix"] == 1
    assert r["vulnerabilities"] == 4 and r["critical"] == 1 and r["high"] == 3


def test_devel_snapshot_is_before_the_release():
    from firmbom.vulns.versions import cmp_generic
    assert cmp_generic("2.7-devel", "2.7") < 0 and cmp_generic("2.7-devel", "2.6") > 0


def test_other_nvd_vendor_names_of_the_same_project(tmp_path):
    import json
    import lzma

    from firmbom.vulns.db import build, open_db
    from firmbom.vulns.match import Subject
    from firmbom.applic import match_all
    items = [{"id": f"CVE-2099-{i}", "published": "2099-01-01", "lastModified": "2099-01-02",
              "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "x"}],
              "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                  {"vulnerable": True, "criteria": f"cpe:2.3:a:{vp}:*:*:*:*:*:*:*:*", "versionEndExcluding": "0.13"}]}]}]}
             for i, vp in ((1, "json-c:json-c"), (2, "json-c_project:json-c"), (3, "acme:json-c"))]
    nvd = tmp_path / "nvd.json.xz"
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"timestamp": "2099-01-03T00:00:00", "cve_items": items}, f)
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd])
    con = open_db(db)
    r = match_all(con, [Subject(ref="j", name="libjson-c", version="0.12.1", purl=None,
                                cpe="cpe:2.3:a:json-c_project:json-c:0.12.1:*:*:*:*:*:*:*")])
    assert sorted(f["id"] for f in r["findings"]) == ["CVE-2099-1", "CVE-2099-2"]  # not acme's json-c

def test_one_binary_from_two_products():
    from firmbom.vulns.match import _also_cpes
    assert _also_cpes("wpad-mini") == [("w1.fi", "wpa_supplicant")] and _also_cpes("wpad") == _also_cpes("wpad-mini")
    assert _also_cpes("hostapd-common") == [] and _also_cpes("wpadmin") == []

def test_package_release_outranks_a_shorter_sighting():
    p = _pkg("acmessh-client", version="9.6p1-r0")
    _note_upstream(p, "9.6")
    assert "firmbom:upstream_version" not in p.properties
    _note_upstream(p, "9.6p1")
    assert p.properties["firmbom:upstream_version"] == "9.6p1"
    q = _pkg("acmelib", version="2.39+git0+be1e627cd7-r1")
    _note_upstream(q, "2.39")
    assert q.properties["firmbom:upstream_version"] == "2.39"