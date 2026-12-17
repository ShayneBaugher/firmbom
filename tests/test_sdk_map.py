"""SDK component maps: release selection, feature indexing, pack determinism, detection (S1), release and vendored
versions (S2, S3), and the negative case. Synthetic SDK trees with invented (Acme) names only; no network.
"""

from __future__ import annotations

import importlib.util
import io
import json
import lzma
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

import pytest

from firmbom.analyze import sdk_map as smap
from firmbom.model import Candidate

_TOOL = Path(__file__).resolve().parents[1] / "tools" / "build_sdk_maps.py"
_spec = importlib.util.spec_from_file_location("build_sdk_maps", _TOOL)
bs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bs)

NET_C = b"""static const char *TAG = "acme_net";
int acme_net_start(void)
{
    ESP_LOGI(TAG, "acme network stack ready %d", 1);
    return 0;
}
"""
LOG_C = b"""static const char *TAG = "acme_log";
void acme_log_flush(void)
{
    ESP_LOGW(TAG, "acme log buffer flushed to storage");
    ESP_LOGW(TAG, "acme banner shared by two components");
}
"""
OTHER_C = b"""static const char *TAG = "acme_other";
void acme_other_init(void)
{
    ESP_LOGI(TAG, "acme banner shared by two components");
}
"""
SHARED_H = b"#define ACME_SHARED_LIMIT 4\n"


def _tgz(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _idf_tree(top: str = "esp-idf-v9.9.9") -> dict[str, bytes]:
    return {
        f"{top}/components/acme_net/src/net.c": NET_C,
        f"{top}/components/acme_net/include/net.h": SHARED_H,
        f"{top}/components/acme_log/src/log.c": LOG_C,
        f"{top}/components/acme_other/src/other.c": OTHER_C,
        f"{top}/components/acme_other/CMakeLists.txt": b"idf_component_register()\n",
    }


@dataclass
class Node:
    path: str
    fmt: str | None = None
    size: int = 0
    sha256: str = ""


class StubView:
    """Just the view calls the SDK map detector makes."""

    def __init__(self, blobs: dict[str, bytes]):
        self.nodes = {p: Node(path=p, fmt=None, size=len(b), sha256=p) for p, b in blobs.items()}
        self.blobs = blobs

    def unique_leaf_files(self):
        return {n.sha256: [n] for n in self.nodes.values()}

    def read(self, node, limit, offset=0):
        return self.blobs[node.path][offset:offset + limit]


def _elf_like(*strings: str) -> bytes:
    body = b"".join(b"\x00" + s.encode("ascii") + b"\x00" for s in strings)
    return b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + body + b"\x00" * 16


def _write_release(out: Path, doc: dict) -> None:
    (out / "releases").mkdir(parents=True, exist_ok=True)
    (out / "releases" / f"{doc['family']}-{doc['release']}.json").write_text(
        json.dumps(doc, sort_keys=True, separators=(",", ":")), encoding="utf-8")


# --- release selection ------------------------------------------------------------------------------------------


def test_stage1_takes_newest_point_per_series_and_stage2_all():
    tags = bs.parse_tags("\n".join(f"abc\trefs/tags/{t}" for t in
                                   ["v4.3.7", "v4.4.1", "v4.4.8", "v5.0.1", "v5.0.9", "v5.4.5", "v5.4.5^{}",
                                    "v5.5.0-rc1", "v6.1.1", "v3.9.9"]))
    assert "v5.4.5" in tags and "v5.4.5^{}" not in tags and "v5.5.0-rc1" not in tags
    one = bs.select_releases(tags, (4, 4), 1)
    assert one == ["v4.4.8", "v5.0.9", "v5.4.5", "v6.1.1"]
    every = bs.select_releases(tags, (4, 4), 2)
    assert every == ["v4.4.1", "v4.4.8", "v5.0.1", "v5.0.9", "v5.4.5", "v6.1.1"]


# --- indexing ---------------------------------------------------------------------------------------------------


def test_features_are_log_tags_strings_symbols_and_source_paths():
    feats = bs.features_of(NET_C.decode(), "components/acme_net/src/net.c")
    assert ("log-tag", "acme_net") in feats
    assert ("string", "acme network stack ready %d") in feats
    assert ("symbol", "acme_net_start") in feats
    assert ("source-path", "components/acme_net/src/net.c") in feats


def test_a_cpp_sources_c_linkage_definition_is_a_symbol():
    src = ('extern "C" esp_err_t acme_flash_init(void)\n{\n    return 0;\n}\n'
           'extern "C" {\n#include "x.h"\n}\nextern "C" int acme_declared_only(void);\n')
    feats = bs.features_of(src, "components/acme_flash/src/api.cpp")
    assert ("symbol", "acme_flash_init") in feats
    assert ("symbol", "acme_declared_only") not in feats


def test_index_keeps_only_features_unique_to_one_component(tmp_path):
    tgz = tmp_path / "idf.tar.gz"
    tgz.write_bytes(_tgz(_idf_tree()))
    per_comp, _ = bs.index_tarball(tgz, "esp-idf")
    comps = bs.uniqueness(per_comp)
    assert set(comps) == {"acme_net", "acme_log", "acme_other"}
    flat = {(k, v) for feats in comps.values() for k, v in feats}
    assert ("string", "acme banner shared by two components") not in flat  # in two components: dropped
    assert ("log-tag", "acme_log") in {tuple(x) for x in comps["acme_log"]}


def test_index_is_deterministic(tmp_path):
    tgz = tmp_path / "idf.tar.gz"
    tgz.write_bytes(_tgz(_idf_tree()))
    a = bs.uniqueness(bs.index_tarball(tgz, "esp-idf")[0])
    b = bs.uniqueness(bs.index_tarball(tgz, "esp-idf")[0])
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_zephyr_components_and_west_manifest(tmp_path):
    assert bs.component_of("zephyr", "kernel/sched.c") == "kernel"
    assert bs.component_of("zephyr", "subsys/net/ip.c") == "subsys/net"
    assert bs.component_of("zephyr", "include/zephyr/kernel.h") is None
    west = ("manifest:\n  projects:\n    - name: acme-hal\n      revision: v2.3.4\n      path: modules/hal/acme\n"
            "    - name: acme-crypto\n      revision: 0123456789abcdef0123456789abcdef01234567\n"
            "      path: modules/lib/crypto\n")
    mods = bs.parse_west(west)
    assert mods["acme-hal"] == {"revision": "v2.3.4", "path": "modules/hal/acme"}
    assert mods["acme-crypto"]["revision"].startswith("0123")


def test_vendored_versions_come_from_the_release_zip_headers(tmp_path):
    z = tmp_path / "idf.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("esp-idf-v9.9.9/components/acme_lib/acme_lib/include/acme_lib/build_info.h",
                    '#define ACME_LIB_VERSION_STRING "1.2.3"\n')
        zf.writestr("esp-idf-v9.9.9/components/acme_net/include/net.h",
                    '#define ACME_NET_VERSION_STRING "9.9.9"\n')  # the release's own version: not vendored
    v = bs.vendored_from_zip(z, "9.9.9")
    assert v == {"acme_lib": {"version": "1.2.3", "source_file": "components/acme_lib/acme_lib/include/acme_lib/"
                                                                  "build_info.h",
                              "macro": "ACME_LIB_VERSION_STRING", "from": "release zip"}}


# --- pack ----------------------------------------------------------------------------------------------------


def _release_doc(tmp_path: Path, version: str = "9.9.9") -> dict:
    tgz = tmp_path / f"idf-{version}.tar.gz"
    tgz.write_bytes(_tgz(_idf_tree(f"esp-idf-v{version}")))
    per_comp, _ = bs.index_tarball(tgz, "esp-idf")
    return {"family": "esp-idf", "release": version, "tag": f"v{version}",
            "sources": [{"kind": "source-tarball", "url": f"https://example.invalid/{version}.tar.gz",
                         "sha256": "0" * 64, "bytes": tgz.stat().st_size}],
            "components": bs.uniqueness(per_comp),
            "vendored": {"acme_lib": {"version": "1.2.3", "source_file": "x.h", "macro": "M", "from": "release zip"}},
            "manifest": {}}


def test_pack_hash_is_deterministic_and_round_trips(tmp_path):
    out = tmp_path / "out"
    _write_release(out, _release_doc(tmp_path))
    first = bs.build_pack(out, tmp_path / "a.json.xz")
    second = bs.build_pack(out, tmp_path / "b.json.xz")
    assert first["pack_sha256"] == second["pack_sha256"]
    assert (tmp_path / "a.json.xz").read_bytes() == (tmp_path / "b.json.xz").read_bytes()
    doc = smap.load(tmp_path / "a.json.xz")
    assert doc is not None and "esp-idf/9.9.9" in doc["releases"]


# --- detection (S1, S2, S3) ------------------------------------------------------------------------------------


def _pack_file(tmp_path: Path, rel: dict) -> Path:
    doc = {"format": smap.FORMAT, "releases": {f"{rel['family']}/{rel['release']}": rel},
           "sources": {}, "pack_sha256": "f" * 64}
    p = tmp_path / "sdk.json.xz"
    p.write_bytes(lzma.compress(json.dumps(doc, sort_keys=True).encode("utf-8")))
    return p


def _framework(version: str | None) -> Candidate:
    return Candidate(name="esp-idf", version=version, type="framework", group_key="sig:esp_idf", owns_files=False)


def _idf_image() -> StubView:
    blob = _elf_like("acme_net", "acme network stack ready %d", "acme_net_start", "acme_log",
                     "acme log buffer flushed to storage", "acme_log_flush")
    return StubView({"firmware.elf": blob})


def test_s1_names_components_and_s2_establishes_the_stated_release(tmp_path, monkeypatch):
    out = tmp_path / "out"
    _write_release(out, _release_doc(tmp_path))
    pack = smap.load(_pack_file(tmp_path, json.loads((out / "releases" / "esp-idf-9.9.9.json").read_text())))
    cands = [_framework("9.9.9")]
    found = smap.candidates(_idf_image(), cands, pack)
    names = {c.name: c for c in found}
    assert set(names) == {"acme_net", "acme_log"}  # acme_other has no feature in the image
    assert names["acme_net"].version == "9.9.9"
    assert names["acme_net"].properties["firmbom:version_basis"].startswith("SDK release 9.9.9")
    assert names["acme_net"].properties["firmbom:sdk_map_pack"] == "f" * 64


def test_framework_named_component_is_absorbed_not_duplicated(tmp_path):
    out = tmp_path / "out"
    _write_release(out, _release_doc(tmp_path))
    pack = smap.load(_pack_file(tmp_path, json.loads((out / "releases" / "esp-idf-9.9.9.json").read_text())))
    named = Candidate(name="acme_net", version=None, type="library", group_key="idf-component:acme_net",
                      owns_files=False)
    found = smap.candidates(_idf_image(), [_framework("9.9.9"), named], pack)
    assert named.version == "9.9.9"  # the framework detector's sighting takes the established version
    assert "acme_net" not in {c.name for c in found}  # no second, duplicate component
    assert "acme_log" in {c.name for c in found}  # a component it did not name is added as before


def test_stated_release_decides_the_components_when_the_map_disagrees(tmp_path):
    """The image states 9.9.8; its strings match 9.9.9 best. The components named are 9.9.8's (the stated one), and
    no release is established: the conflict is recorded, and no SDK-own component takes a version."""
    rel_a = _release_doc(tmp_path, "9.9.9")
    rel_b = _release_doc(tmp_path, "9.9.8")
    rel_b["components"] = {"acme_other": [["log-tag", "acme_other"], ["symbol", "acme_other_init"],
                                          ["string", "acme other only in the older release"]]}
    doc = {"format": smap.FORMAT, "releases": {"esp-idf/9.9.9": rel_a, "esp-idf/9.9.8": rel_b},
           "sources": {}, "pack_sha256": "e" * 64}
    p = tmp_path / "two.json.xz"
    p.write_bytes(lzma.compress(json.dumps(doc, sort_keys=True).encode("utf-8")))
    pack = smap.load(p)
    found = smap.candidates(_idf_image(), [_framework("9.9.8")], pack)
    assert "acme_net" not in {c.name for c in found}  # 9.9.9 only: not the stated release's
    assert all(c.version is None for c in found)
    assert all(c.properties.get("firmbom:sdk_release_conflict") for c in found)


def test_vendored_component_is_never_given_the_sdk_release(tmp_path):
    rel = {"family": "esp-idf", "release": "9.9.9", "tag": "v9.9.9", "sources": [],
           "components": {"acme_lib": [["log-tag", "acme_lib"], ["string", "acme lib internal banner"],
                                       ["symbol", "acme_lib_init"]]},
           "vendored": {"acme_lib": {"version": "1.2.3", "source_file": "x.h", "macro": "M", "from": "release zip"}},
           "manifest": {}}
    pack = smap.load(_pack_file(tmp_path, rel))
    view = StubView({"firmware.elf": _elf_like("acme_lib", "acme lib internal banner", "acme_lib_init")})
    found = smap.candidates(view, [_framework("9.9.9")], pack)
    lib = [c for c in found if c.name == "acme_lib"]
    assert len(lib) == 1
    assert lib[0].version == "1.2.3"  # the library's own vendored version (S3), never the SDK release 9.9.9
    assert lib[0].properties["firmbom:version_basis"].startswith("SDK manifest")


def test_s2_without_evidence_gives_no_version_and_states_the_range(tmp_path):
    out = tmp_path / "out"
    _write_release(out, _release_doc(tmp_path))
    pack = smap.load(_pack_file(tmp_path, json.loads((out / "releases" / "esp-idf-9.9.9.json").read_text())))
    found = smap.candidates(_idf_image(), [_framework(None), ], pack)
    for c in found:
        assert c.version is None
        assert c.properties["firmbom:sdk_release_range"] == "9.9.9"  # one release in the pack: that release


def test_evidence_removed_means_no_component(tmp_path):
    out = tmp_path / "out"
    _write_release(out, _release_doc(tmp_path))
    pack = smap.load(_pack_file(tmp_path, json.loads((out / "releases" / "esp-idf-9.9.9.json").read_text())))
    thin = StubView({"firmware.elf": _elf_like("acme_net")})  # one feature only: below MIN_FEATURES
    assert smap.candidates(thin, [_framework("9.9.9")], pack) == []


def test_s3_vendored_version_only_when_unstated_and_established(tmp_path):
    out = tmp_path / "out"
    _write_release(out, _release_doc(tmp_path))
    pack = smap.load(_pack_file(tmp_path, json.loads((out / "releases" / "esp-idf-9.9.9.json").read_text())))
    lib = Candidate(name="acme_lib", version=None, type="library", group_key="sig:acme_lib", owns_files=False)
    smap.candidates(_idf_image(), [_framework("9.9.9"), lib], pack)
    assert lib.version == "1.2.3"
    assert lib.properties["firmbom:version_basis"].startswith("SDK manifest")
    stated = Candidate(name="acme_lib", version="0.0.1", type="library", group_key="sig:acme_lib", owns_files=False)
    smap.candidates(_idf_image(), [_framework("9.9.9"), stated], pack)
    assert stated.version == "0.0.1"  # the binary's own version is never replaced
    unestablished = Candidate(name="acme_lib", version=None, type="library", group_key="sig:acme_lib", owns_files=False)
    smap.candidates(_idf_image(), [_framework("8.8.8"), unestablished], pack)  # stated release not in the pack
    assert unestablished.version is None


def test_negative_non_sdk_image_gets_nothing(tmp_path):
    out = tmp_path / "out"
    _write_release(out, _release_doc(tmp_path))
    pack = smap.load(_pack_file(tmp_path, json.loads((out / "releases" / "esp-idf-9.9.9.json").read_text())))
    other = Candidate(name="busybox", version="1.0", type="application", group_key="name:busybox", owns_files=False)
    assert smap.candidates(_idf_image(), [other], pack) == []


def test_no_pack_means_nothing(monkeypatch):
    monkeypatch.setenv(smap.PACK_ENV, "")
    assert smap.load() is None
    assert smap.candidates(_idf_image(), [_framework("9.9.9")], None) == []

# --- components an application image implies ---------------------------------------------------------------------


def _implied_pack(tmp_path: Path, version: str = "9.9.9") -> dict:
    rel = _release_doc(tmp_path, version)
    rel["components"] = dict(rel["components"])
    rel["components"].update({
        "acme_fmt": [["source-path", "components/acme_fmt/esp_app_desc.c"],
                     ["source-path", "components/acme_fmt/test_apps/main/esp_app_desc.c"]],
        "xtensa": [["source-path", "components/xtensa/xtensa_context.S"]],
        "riscv": [["source-path", "components/riscv/interrupt.c"]],
        "cxx": [["source-path", "components/cxx/cxx_guards.cpp"]],
        "esp_common": [["source-path", "components/esp_common/src/esp_err_to_name.c"]],
        "esp_security": [["source-path", "components/esp_security/src/init.c"]],
        "esp_timer": [["source-path", "components/esp_timer/src/esp_timer_init.c"]],
        "pthread": [["source-path", "components/pthread/pthread.c"]],
    })
    return smap.load(_pack_file(tmp_path, rel))


def _described_framework(version: str) -> Candidate:
    from firmbom.model import Evidence
    fw = _framework(version)
    fw.evidence = [Evidence("firmware:esp_app_desc", "IDF version in the application descriptor",
                            "app.bin#0x20", "idf=v9.9.9", 0.95)]
    return fw


def _esp_header(chip_id: int) -> bytes:
    head = bytes([0xE9, 3, 2, 0x20]) + b"\x00" * 8 + chip_id.to_bytes(2, "little") + b"\x00" * 10
    return head + b"\x00" * 300


def _image_with_header(chip_id: int) -> StubView:
    blob = _elf_like("acme_net", "acme network stack ready %d", "acme_net_start", "acme_log",
                     "acme log buffer flushed to storage", "acme_log_flush")
    return StubView({"firmware.elf": blob, "app.bin": _esp_header(chip_id)})


def test_application_descriptor_implies_the_component_that_defines_it(tmp_path):
    found = smap.candidates(_image_with_header(0), [_described_framework("9.9.9")], _implied_pack(tmp_path))
    fmt = [c for c in found if c.name == "acme_fmt"]
    assert len(fmt) == 1 and fmt[0].version == "9.9.9"
    assert fmt[0].evidence[0].method == "sdk-map-implied"
    assert fmt[0].properties["firmbom:sdk_implied"]


def test_implied_component_names_the_file_not_the_offset(tmp_path):
    # the descriptor's location is app.bin#0x20; the component's file is app.bin, which the framework also holds,
    # so composition can nest the component in the framework
    found = smap.candidates(_image_with_header(0), [_described_framework("9.9.9")], _implied_pack(tmp_path))
    for name in ("acme_fmt", "esp_common"):
        comp = next(c for c in found if c.name == name)
        assert comp.files == ["app.bin"]


def test_chip_id_implies_the_core_architecture_component(tmp_path):
    pack = _implied_pack(tmp_path)
    names = {c.name for c in smap.candidates(_image_with_header(0), [_described_framework("9.9.9")], pack)}
    assert "xtensa" in names and "riscv" not in names
    names = {c.name for c in smap.candidates(_image_with_header(5), [_described_framework("9.9.9")], pack)}
    assert "riscv" in names and "xtensa" not in names


def test_common_requirements_are_linked_into_an_application_image(tmp_path):
    found = smap.candidates(_image_with_header(0), [_described_framework("9.9.9")], _implied_pack(tmp_path))
    assert {"cxx", "esp_common"} <= {c.name for c in found}


def test_a_required_component_that_forces_its_own_link_is_in_an_application_image(tmp_path):
    found = {c.name: c for c in smap.candidates(_image_with_header(0), [_described_framework("9.9.9")],
                                                _implied_pack(tmp_path))}
    assert found["esp_security"].evidence[0].method == "sdk-map-implied"
    assert found["esp_timer"].evidence[0].method == "sdk-map-implied"
    assert found["pthread"].evidence[0].method == "sdk-map-implied"
    # a release before the one the rule was measured in (5.4) is not assumed to force the same links
    old = tmp_path / "old53"
    old.mkdir()
    names = {c.name for c in smap.candidates(_image_with_header(0), [_described_framework("5.3.0")],
                                             _implied_pack(old, "5.3.0"))}
    assert "esp_timer" not in names and "esp_security" not in names
    # a release without the component (before 5.4) implies nothing of it
    older = tmp_path / "older"
    older.mkdir()
    found = smap.candidates(_image_with_header(0), [_described_framework("9.9.9")],
                            smap.load(_pack_file(older, _release_doc(older))))
    assert "esp_security" not in {c.name for c in found}


def test_nothing_is_implied_without_the_application_descriptor(tmp_path):
    found = smap.candidates(_image_with_header(0), [_framework("9.9.9")], _implied_pack(tmp_path))
    assert {c.name for c in found} == {"acme_net", "acme_log"}


def test_implied_component_the_release_lacks_is_not_named(tmp_path):
    rel = _release_doc(tmp_path)  # acme_net, acme_log, acme_other only
    pack = smap.load(_pack_file(tmp_path, rel))
    found = smap.candidates(_image_with_header(0), [_described_framework("9.9.9")], pack)
    assert {c.name for c in found} == {"acme_net", "acme_log"}


def _library_pack(tmp_path: Path, archives: list[str]) -> dict:
    rel = _release_doc(tmp_path)
    rel["components"] = dict(rel["components"])
    rel["components"]["acme_radio"] = [["source-path", "components/acme_radio/src/adapter.c"]]
    rel["libraries"] = {"acme_net": {"archives": archives, "chips": ["esp32"]}}
    return smap.load(_pack_file(tmp_path, rel))


def test_a_prebuilt_library_implies_the_component_that_links_it(tmp_path):
    # acme_net is a binary-only archive under components/acme_radio: the image naming it was linked with acme_radio
    pack = _library_pack(tmp_path, ["components/acme_radio/lib/esp32/libnet.a", "components/acme_radio/lib/esp32c3/libnet.a"])
    found = {c.name: c for c in smap.candidates(_idf_image(), [_framework("9.9.9")], pack)}
    radio = found["acme_radio"]
    assert radio.version == "9.9.9"
    assert radio.evidence[0].method == "sdk-map-implied" and "acme_net" in radio.evidence[0].detail
    assert radio.files == found["acme_net"].files


def test_a_component_that_references_another_unconditionally_implies_it(tmp_path, monkeypatch):
    monkeypatch.setattr(smap, "IDF_LINKED_WITH", (("acme_net", "acme_radio", "5.4.0", "acme_net calls acme_radio"),))
    pack = _library_pack(tmp_path, [])
    found = {c.name: c for c in smap.candidates(_idf_image(), [_framework("9.9.9")], pack)}
    assert "acme_net" in found and found["acme_radio"].evidence[0].detail.endswith("acme_net calls acme_radio")
    # a release older than the one the reference was read in implies nothing
    monkeypatch.setattr(smap, "IDF_LINKED_WITH", (("acme_net", "acme_radio", "10.0.0", "acme_net calls acme_radio"),))
    assert "acme_radio" not in {c.name for c in smap.candidates(_idf_image(), [_framework("9.9.9")], pack)}


def test_a_checked_calls_text_names_the_component_defining_the_function(tmp_path):
    rel = _release_doc(tmp_path)
    rel["components"] = dict(rel["components"])
    rel["components"]["acme_radio"] = [["symbol", "acme_radio_init"], ["source-path", "components/acme_radio/r.c"]]
    pack = smap.load(_pack_file(tmp_path, rel))
    blob = _elf_like("acme_net", "acme network stack ready %d", "acme_net_start", "acme_log",
                     "acme log buffer flushed to storage", "acme_log_flush", "acme_radio_init(&radio_cfg)")
    found = {c.name: c for c in smap.candidates(StubView({"firmware.elf": blob}), [_framework("9.9.9")], pack)}
    assert found["acme_radio"].evidence[0].quote == "acme_radio_init(&radio_cfg)"
    # a message that only mentions the call, or a function no component defines, names nothing
    blob = _elf_like("acme_net", "acme network stack ready %d", "acme_net_start", "acme_log",
                     "acme log buffer flushed to storage", "acme_log_flush", "acme_radio_init(&radio_cfg) failed",
                     "other_init(&cfg)")
    found = smap.candidates(StubView({"firmware.elf": blob}), [_framework("9.9.9")], pack)
    assert "acme_radio" not in {c.name for c in found}


def test_a_library_whose_archives_lie_in_two_components_implies_neither(tmp_path):
    pack = _library_pack(tmp_path, ["components/acme_radio/lib/libnet.a", "components/acme_log/lib/libnet.a"])
    names = {c.name for c in smap.candidates(_idf_image(), [_framework("9.9.9")], pack)}
    assert "acme_radio" not in names


def test_conflicting_architectures_imply_none(tmp_path):
    blob = _esp_header(0)
    view = StubView({"a.bin": blob, "b.bin": _esp_header(5) + b"\x01"})
    assert smap._image_arch(view) == (None, "")
    assert smap._image_arch(StubView({"a.bin": blob}))[0] == "xtensa"

# --- Zephyr modules implied by driver device names ------------------------------------------------------------------


def _zephyr_pack(tmp_path: Path) -> dict:
    rel = {"family": "zephyr", "release": "9.9.9", "tag": "v9.9.9", "sources": [],
           "components": {"kernel": [["string", "acme kernel banner one"], ["string", "acme kernel banner two"],
                                     ["string", "acme kernel banner three"]]},
           "vendored": {}, "manifest": {}, "modules": {"hal_acme": {"revision": "v1.0.0", "path": "modules/hal/acme"}}}
    return smap.load(_pack_file(tmp_path, rel))


def _zephyr_image(*device_names: str) -> StubView:
    return StubView({"zephyr.bin": _elf_like("acme kernel banner one", "acme kernel banner two",
                                             "acme kernel banner three", *device_names)})


def test_driver_device_name_implies_its_hal_module(tmp_path, monkeypatch):
    monkeypatch.setattr(smap, "ZEPHYR_DRIVER_MODULES", ((__import__("re").compile(rb"^[a-z]+_acmex_[a-z]+$"),
                                                         "hal_acme"),))
    zephyr = Candidate(name="zephyr", version="9.9.9", type="operating-system", group_key="sig:zephyr",
                       owns_files=False)
    found = smap.candidates(_zephyr_image("uart_acmex_uarte"), [zephyr], _zephyr_pack(tmp_path))
    mod = [c for c in found if c.name == "hal_acme"]
    assert len(mod) == 1 and mod[0].evidence[0].quote == "uart_acmex_uarte"
    assert mod[0].properties["firmbom:sdk_implied"]
    none = smap.candidates(_zephyr_image("uart_other_uarte"), [zephyr], _zephyr_pack(tmp_path))
    assert "hal_acme" not in {c.name for c in none}


def test_a_soc_familys_device_set_implies_its_hal_module(tmp_path, monkeypatch):
    monkeypatch.setattr(smap, "ZEPHYR_DEVICE_SETS", (((b"clock@4000", b"gpio@5000"), "hal_acme", "acme devices"),))
    zephyr = Candidate(name="zephyr", version="9.9.9", type="operating-system", group_key="sig:zephyr",
                       owns_files=False)
    found = smap.candidates(_zephyr_image("clock@4000", "gpio@5000"), [zephyr], _zephyr_pack(tmp_path))
    mod = [c for c in found if c.name == "hal_acme"]
    assert len(mod) == 1 and mod[0].evidence[0].quote == "clock@4000"
    # one device of the set is not enough (another SoC can put a GPIO at the same address)
    one = smap.candidates(_zephyr_image("gpio@5000"), [zephyr], _zephyr_pack(tmp_path))
    assert "hal_acme" not in {c.name for c in one}


def test_driver_name_of_a_module_the_release_lacks_names_nothing(tmp_path):
    zephyr = Candidate(name="zephyr", version="9.9.9", type="operating-system", group_key="sig:zephyr",
                       owns_files=False)
    found = smap.candidates(_zephyr_image("uart_nrfx_uarte"), [zephyr], _zephyr_pack(tmp_path))
    assert "hal_nordic" not in {c.name for c in found}  # this release's west projects hold only hal_acme


def _zephyr_modules_pack(tmp_path: Path) -> dict:
    rel = {"family": "zephyr", "release": "9.9.9", "tag": "v9.9.9", "sources": [],
           "components": {"kernel": [["string", "acme kernel banner one"], ["string", "acme kernel banner two"],
                                     ["string", "acme kernel banner three"]]},
           "vendored": {}, "manifest": {}, "modules": {"segger": {"revision": "abc123", "path": "modules/debug/segger"}}}
    return smap.load(_pack_file(tmp_path, rel))


def test_a_constant_of_a_modules_own_source_implies_the_module(tmp_path):
    zephyr = Candidate(name="zephyr", version="9.9.9", type="operating-system", group_key="sig:zephyr",
                       owns_files=False)
    found = {c.name: c for c in smap.candidates(_zephyr_image("Terminal", "TTR REGGES"), [zephyr],
                                                _zephyr_modules_pack(tmp_path))}
    seg = found["segger"]
    assert seg.version is None and seg.properties["firmbom:sdk_module_revision"] == "abc123"
    assert seg.evidence[0].method == "sdk-map-implied" and seg.evidence[0].quote == "TTR REGGES"
    # the forward ID is text about RTT (a host tool's message), not the module's initialiser
    found = smap.candidates(_zephyr_image("SEGGER RTT"), [zephyr], _zephyr_modules_pack(tmp_path))
    assert "segger" not in {c.name for c in found}


def test_a_modules_constant_table_in_the_images_bytes_implies_the_module(tmp_path):
    """TinyCrypt's secp256r1 struct (p then n, little-endian words): raw bytes, not a string. The same constants as
    separate arrays in another order (mbedtls: p, b, ..., n) imply nothing."""
    zephyr = Candidate(name="zephyr", version="9.9.9", type="operating-system", group_key="sig:zephyr",
                       owns_files=False)
    rel = {"family": "zephyr", "release": "9.9.9", "tag": "v9.9.9", "sources": [],
           "components": {"kernel": [["string", "acme kernel banner one"], ["string", "acme kernel banner two"],
                                     ["string", "acme kernel banner three"]]},
           "vendored": {}, "manifest": {}, "modules": {"tinycrypt": {"revision": "def456", "path": "modules/crypto/tinycrypt"}}}
    pack = smap.load(_pack_file(tmp_path, rel))
    base = _elf_like("acme kernel banner one", "acme kernel banner two", "acme kernel banner three")
    found = {c.name: c for c in smap.candidates(StubView({"zephyr.bin": base + b"\x08\x00\x00\x00" + smap._P256_P
                                                          + smap._P256_N + b"\x01" * 8}), [zephyr], pack)}
    tc = found["tinycrypt"]
    assert tc.evidence[0].method == "sdk-map-implied" and tc.files == ["zephyr.bin"]
    apart = base + smap._P256_P + b"\x5a" * 32 + smap._P256_N
    assert "tinycrypt" not in {c.name for c in smap.candidates(StubView({"zephyr.bin": apart}), [zephyr], pack)}


def test_a_stated_release_with_no_feature_in_the_image_still_implies_but_establishes_nothing(tmp_path):
    # a small sample: the banner states 9.9.9, no feature of any release is in the image; the module the release's
    # own constant implies is named, versionless, with the stated release as its range
    zephyr = Candidate(name="zephyr", version="9.9.9", type="operating-system", group_key="sig:zephyr",
                       owns_files=False)
    view = StubView({"zephyr.bin": _elf_like("hello", "TTR REGGES")})
    found = {c.name: c for c in smap.candidates(view, [zephyr], _zephyr_modules_pack(tmp_path))}
    assert set(found) == {"segger"}
    assert found["segger"].properties["firmbom:sdk_release_range"] == "9.9.9"
    assert "firmbom:version_basis" not in found["segger"].properties
    # nothing stated and nothing matched: nothing at all
    assert smap.candidates(view, [Candidate(name="zephyr", version=None, type="operating-system",
                                            group_key="sig:zephyr", owns_files=False)],
                           _zephyr_modules_pack(tmp_path)) == []


def test_nrfx_driver_names_match_the_nordic_pattern():
    pat = smap.ZEPHYR_DRIVER_MODULES[0][0]
    assert pat.match(b"uart_nrfx_uarte") and pat.match(b"spi_nrfx_spim")
    assert not pat.match(b"nrfx_clock") and not pat.match(b"uart_nrfx")
