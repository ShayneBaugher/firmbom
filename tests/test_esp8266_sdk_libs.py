"""Libraries the ESP8266 SDK releases bundle (data/esp8266_sdk_libs.json): the versions are the ones the public SDK
repositories state in their headers; they are applied only when the SDK release is established, never over a version
the image's own strings state, and wpa_supplicant (no release states a version) is never named by it."""

from __future__ import annotations

import json
import struct
from pathlib import Path

from firmbom.analyze import sdk_map as smap
from firmbom.model import Candidate, Evidence
from firmbom.scan import scan

NONOS = "esp8266-nonos-sdk"
RTOS = "esp8266-rtos-sdk"


def _table() -> dict:
    return json.loads(smap.ESP8266_LIBS.read_text(encoding="utf-8"))


def _sdk(name: str, version: str | None, idf: str | None = None, file: str = "fw/user1.bin") -> Candidate:
    props = {"firmbom:idf_version": idf} if idf is not None else {}
    return Candidate(name=name, version=version, type="framework", group_key=f"sig:{name.replace('-', '_')}",
                     owns_files=False, files=[file], properties=props)


def _by_name(found: list[Candidate]) -> dict[str, Candidate]:
    return {c.name: c for c in found}


# ---------------------------------------------------------------- the table

def test_table_holds_what_the_sdk_headers_state():
    fam = _table()["families"]
    n = fam[NONOS]["releases"]
    for rel in ("2.2.0", "2.2.1", "3.0.0", "3.0.3", "3.0.5", "3.0.6-dev"):
        assert {k: v["version"] for k, v in n[rel]["libs"].items()} == {"lwip": "1.4.0-rc2", "mbedtls": "2.2.1",
                                                                       "axtls": "1.4.9"}, rel
    # the first two releases ship liblwip.a and libssl.a without their headers: only the open-source lwIP template
    assert {k: v["version"] for k, v in n["2.0.0"]["libs"].items()} == {"lwip": "1.4.0-rc2"}
    assert n["2.1.0"]["libs"]["lwip"]["source_file"].startswith("examples/lwip_open_src_template_proj/")
    r = fam[RTOS]["releases"]
    assert {k: v["version"] for k, v in r["2.0.0"]["libs"].items()} == {
        "lwip": "1.4.1-dev", "mbedtls": "2.2.1", "axtls": "1.5.3", "freertos": "7.5.2"}
    assert r["3.0"]["libs"]["axtls"]["version"] == "1.5.3" and r["3.0"]["libs"]["mbedtls"]["version"] == "2.8.0"
    assert {k: v["version"] for k, v in r["3.4"]["libs"].items()} == {
        "lwip": "2.1.3-dev", "mbedtls": "2.16.5", "freertos": "10.0.1"}  # axTLS is gone from v3.2 on


def test_every_entry_names_its_source_and_nobody_states_wpa_supplicant():
    for fam in _table()["families"].values():
        for key, rel in fam["releases"].items():
            assert rel["tags"] and set(rel["linked"]["libs"]) <= set(rel["libs"]) | {"freertos"}, key
            assert rel["linked"]["basis"], key
            for lib, info in rel["libs"].items():
                assert info["version"] and info["source_file"] and info["from"], (key, lib)
                assert lib != "wpa_supplicant"


# ---------------------------------------------------------------- applying it

def test_nonos_release_names_the_lwip_every_application_links():
    found = _by_name(smap.esp8266_bundled([_sdk(NONOS, "3.0.5")]))
    assert set(found) == {"lwip"}  # mbedTLS and axTLS are linked only by the applications that use TLS
    lw = found["lwip"]
    assert lw.version == "1.4.0-rc2" and lw.group_key == "sig:lwip" and lw.files == ["fw/user1.bin"]
    assert lw.properties["firmbom:version_basis"].startswith("SDK release 3.0.5 manifest: ESP8266_NONOS_SDK v3.0.5")
    assert lw.properties["firmbom:sdk_vendored_source"] == "third_party/include/lwip/init.h"
    assert "-llwip" in lw.properties["firmbom:presence_basis"]
    assert lw.evidence[0].method == "sdk-bundled" and lw.evidence[0].confidence >= 0.8


def test_string_evidence_is_never_duplicated_or_replaced():
    named = Candidate(name="lwip", version="2.0.0", type="library", group_key="sig:lwip", owns_files=False)
    assert smap.esp8266_bundled([_sdk(NONOS, "3.0.5"), named]) == []
    assert named.version == "2.0.0" and "firmbom:version_basis" not in named.properties


def test_a_named_library_without_a_version_takes_the_releases_and_records_the_basis():
    tls = Candidate(name="mbedtls", version=None, type="library", group_key="sig:mbedtls", owns_files=False,
                    evidence=[Evidence("signature:mbedtls", "markers", "fw/user1.bin", "mbedtls_ssl_handshake", 0.85)])
    lw = Candidate(name="lwip", version=None, type="library", group_key="sig:lwip", owns_files=False)
    found = smap.esp8266_bundled([_sdk(NONOS, "3.0.5"), tls, lw])
    assert found == []  # both were named by their own strings: no second sighting
    assert tls.version == "2.2.1" and lw.version == "1.4.0-rc2"
    assert tls.properties["firmbom:version_basis"].startswith("SDK release 3.0.5 manifest")
    assert tls.properties["firmbom:sdk_vendored_source"] == "third_party/include/mbedtls/version.h"
    assert [e.method for e in tls.evidence] == ["signature:mbedtls", "sdk-bundled"]  # the strings stay the first evidence


def test_an_unlinked_library_is_filled_when_named_but_never_added():
    ax = Candidate(name="axtls", version=None, type="library", group_key="name:axtls", owns_files=False)
    smap.esp8266_bundled([_sdk(NONOS, "3.0.5"), ax])
    assert ax.version == "1.4.9"
    assert "mbedtls" not in _by_name(smap.esp8266_bundled([_sdk(NONOS, "3.0.5")]))


def test_a_release_the_table_does_not_hold_names_nothing():
    assert smap.esp8266_bundled([_sdk(NONOS, "9.9.9")]) == []
    assert smap.esp8266_bundled([_sdk(NONOS, None)]) == []
    assert smap.esp8266_bundled([_sdk(NONOS, "3.0.5-dev")]) == []  # a development tree: not the release's headers
    assert smap.esp8266_bundled([Candidate(name="busybox", version="3.0.5", type="application")]) == []


def test_sightings_that_state_two_releases_establish_none():
    assert smap.esp8266_bundled([_sdk(NONOS, "3.0.5"), _sdk(NONOS, "3.0.4")]) == []
    assert _by_name(smap.esp8266_bundled([_sdk(NONOS, "3.0.5"), _sdk(NONOS, "3.0.5")]))["lwip"].version == "1.4.0-rc2"


def test_rtos_v1_v2_release_names_lwip_and_freertos():
    found = _by_name(smap.esp8266_bundled([_sdk(RTOS, "2.0.0")]))
    assert {n: c.version for n, c in found.items()} == {"lwip": "1.4.1-dev", "freertos": "7.5.2"}
    assert found["freertos"].group_key == "sig:freertos"
    assert _by_name(smap.esp8266_bundled([_sdk(RTOS, "1.5.0-dev")]))["freertos"].version == "7.5.2"


def test_rtos_v3_release_is_the_exact_tag_the_descriptor_states():
    found = _by_name(smap.esp8266_bundled([_sdk(RTOS, "3.4", idf="v3.4")]))
    assert {n: c.version for n, c in found.items()} == {"lwip": "2.1.3-dev", "freertos": "10.0.1"}
    for snapshot in ("v3.4-12-g1a2b3c4", "v3.4-dirty", "v3.4-12-g1a2b3c4-dirty", "3.4.1"):
        assert smap.esp8266_bundled([_sdk(RTOS, "3.4", idf=snapshot)]) == [], snapshot
    # a signature sighting that states 3.4 does not outvote a descriptor of a snapshot
    assert smap.esp8266_bundled([_sdk(RTOS, "3.4", idf="v3.4-12-g1a2b3c4"), _sdk(RTOS, "3.4")]) == []


def test_rtos_v3_adds_only_the_libraries_its_source_links_everywhere():
    only_rtos = _by_name(smap.esp8266_bundled([_sdk(RTOS, "3.1", idf="v3.1")]))
    assert set(only_rtos) == {"freertos"}  # v3.1: the scheduler is started by the SDK; lwIP is up to the application
    both = _by_name(smap.esp8266_bundled([_sdk(RTOS, "3.3", idf="v3.3")]))
    assert {n: c.version for n, c in both.items()} == {"lwip": "2.0.3", "freertos": "10.0.1"}
    lw = Candidate(name="lwip", version=None, type="library", group_key="sig:lwip", owns_files=False)
    smap.esp8266_bundled([_sdk(RTOS, "3.1", idf="v3.1"), lw])
    assert lw.version == "2.0.3"  # named by the image's strings: it takes the release's version


def test_the_two_sdk_families_do_not_mix():
    found = smap.esp8266_bundled([_sdk(NONOS, "2.0.0", file="a/user1.bin"), _sdk(RTOS, "2.0.0", file="b/app.bin")])
    versions = sorted((c.name, c.version) for c in found)
    assert versions == [("freertos", "7.5.2"), ("lwip", "1.4.0-rc2"), ("lwip", "1.4.1-dev")]


# ---------------------------------------------------------------- through the scan

NONOS_BOOT = ("SDK ver: %s compiled @ Oct  9 2021 09:52:05", "need boot 1.4+",
              "system param error, use last saved param!", "rf cal sector: %d", "Firmware ONLY supports ESP8266!!!")


def _nonos_image(release: str, *extra: bytes) -> bytes:
    return (b"\xff" * 64 + b"\0" + b"\0".join(t.encode() for t in NONOS_BOOT) + b"\0" + release.encode() + b"\0"
            + b"\0".join(extra) + b"\xff" * 64)


def test_nonos_image_reports_its_lwip(tmp_path: Path):
    img = tmp_path / "user1.bin"
    img.write_bytes(_nonos_image("3.0.5(b29dcd3)"))
    comps = scan(img, tmp_path / "w", isolate=False).components
    got = {(c.name, c.version) for c in comps}
    assert ("esp8266-nonos-sdk", "3.0.5") in got and ("lwip", "1.4.0-rc2") in got, sorted(got, key=str)
    lw = next(c for c in comps if c.name == "lwip")
    assert lw.properties["firmbom:version_basis"].startswith("SDK release 3.0.5 manifest")
    assert not any(c.name in ("mbedtls", "axtls", "wpa_supplicant") for c in comps)


def test_nonos_image_with_its_own_lwip_string_keeps_it(tmp_path: Path):
    img = tmp_path / "user1.bin"
    img.write_bytes(_nonos_image("3.0.5(b29dcd3)", b"lwIP 2.1.2", b"tcp_input: short packet", b"netif_add"))
    comps = scan(img, tmp_path / "w", isolate=False).components
    lw = [c for c in comps if c.name == "lwip"]
    assert len(lw) == 1 and lw[0].version == "2.1.2", [(c.name, c.version) for c in comps]
    assert "firmbom:sdk_release" not in lw[0].properties


def test_a_development_build_gets_no_bundled_versions(tmp_path: Path):
    img = tmp_path / "user1.bin"
    img.write_bytes(_nonos_image("3.0.5-dev(b29dcd3)"))
    comps = scan(img, tmp_path / "w", isolate=False).components
    assert not [c for c in comps if c.name == "lwip"]


ESP_MAGIC = 0xABCD5432


def _pad(s: bytes, n: int) -> bytes:
    return s[:n].ljust(n, b"\0")


def _rtos_v3_image(idf: bytes) -> bytes:
    desc = (struct.pack("<II", ESP_MAGIC, 0) + b"\0" * 8 + _pad(b"1", 32) + _pad(b"acme_app", 32)
            + _pad(b"12:00:00", 16) + _pad(b"Jan  1 2026", 16) + _pad(idf, 32) + b"\0" * 32).ljust(256, b"\0")
    return b"\xff" * 0x100 + struct.pack("<II", 0x40200010, 4096) + desc + b"\xff" * 64


def test_rtos_v3_image_of_a_release_reports_freertos_and_lwip(tmp_path: Path):
    img = tmp_path / "app.bin"
    img.write_bytes(_rtos_v3_image(b"v3.4"))
    comps = scan(img, tmp_path / "w", isolate=False).components
    got = {(c.name, c.version) for c in comps}
    assert ("esp8266-rtos-sdk", "3.4") in got and ("freertos", "10.0.1") in got and ("lwip", "2.1.3-dev") in got, \
        sorted(got, key=str)


def test_rtos_v3_snapshot_reports_no_bundled_versions(tmp_path: Path):
    img = tmp_path / "app.bin"
    img.write_bytes(_rtos_v3_image(b"v3.4-12-g1a2b3c4"))
    comps = scan(img, tmp_path / "w", isolate=False).components
    assert ("esp8266-rtos-sdk", "3.4") in {(c.name, c.version) for c in comps}
    assert not [c for c in comps if c.name in ("freertos", "lwip")]
