"""Prebuilt libraries of an ESP-IDF release: the ar / ELF reader and the release index that takes them.

Every archive here is synthetic (Acme names, a few bytes); no SDK data is used."""

from __future__ import annotations

import importlib.util
import io
import json
import struct
import tarfile
import zipfile
from pathlib import Path

_TOOL = Path(__file__).resolve().parents[1] / "tools" / "build_sdk_maps.py"
_spec = importlib.util.spec_from_file_location("build_sdk_maps", _TOOL)
bs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bs)


def _elf32(rodata: bytes, funcs: list[str]) -> bytes:
    """A little-endian ELF32 relocatable: .shstrtab, .rodata, .symtab (global functions), .strtab."""
    shstr = b"\x00.shstrtab\x00.rodata\x00.symtab\x00.strtab\x00"
    names = {".shstrtab": 1, ".rodata": 11, ".symtab": 19, ".strtab": 27}
    strtab = b"\x00" + b"".join(f.encode("ascii") + b"\x00" for f in funcs)
    symtab = b"\x00" * 16
    pos = 1
    for f in funcs:
        symtab += struct.pack("<IIIBBH", pos, 0, 0, (1 << 4) | 2, 0, 2)  # GLOBAL FUNC, defined in section 2
        pos += len(f) + 1
    blobs, off = [], 52
    layout = {}
    for key, data in (("shstr", shstr), ("rodata", rodata), ("symtab", symtab), ("strtab", strtab)):
        layout[key] = (off, len(data))
        blobs.append(data)
        off += len(data)
    off += (-off) % 4
    shoff = off
    sh = b"\x00" * 40  # section 0: null
    sh += struct.pack("<IIIIIIIIII", names[".shstrtab"], 3, 0, 0, *layout["shstr"], 0, 0, 1, 0)
    sh += struct.pack("<IIIIIIIIII", names[".rodata"], 1, 2, 0, *layout["rodata"], 0, 0, 1, 0)
    sh += struct.pack("<IIIIIIIIII", names[".symtab"], 2, 0, 0, *layout["symtab"], 4, 1, 4, 16)
    sh += struct.pack("<IIIIIIIIII", names[".strtab"], 3, 0, 0, *layout["strtab"], 0, 0, 1, 0)
    head = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    head += struct.pack("<HHIIIIIHHHHHH", 1, 40, 1, 0, 0, shoff, 0, 52, 0, 0, 40, 5, 1)
    body = b"".join(blobs)
    body += b"\x00" * (shoff - 52 - len(body))
    return head + body + sh


def _ar(members: list[tuple[str, bytes]]) -> bytes:
    """A GNU ar archive; names longer than 15 characters go to the '//' table."""
    out = b"!<arch>\n"
    table = b""
    refs = []
    for name, _ in members:
        if len(name) + 1 > 15:
            refs.append(len(table))
            table += name.encode("ascii") + b"/\n"
        else:
            refs.append(None)
    if table:
        out += _hdr("//", len(table)) + table + (b"\n" if len(table) & 1 else b"")
    for (name, data), ref in zip(members, refs):
        label = f"/{ref}" if ref is not None else f"{name}/"
        out += _hdr(label, len(data)) + data + (b"\n" if len(data) & 1 else b"")
    return out


def _hdr(name: str, size: int) -> bytes:
    return f"{name:<16}{0:<12}{0:<6}{0:<6}{644:<8}{size:<10}".encode("ascii") + b"`\n"


def test_ar_reader_resolves_short_and_long_names():
    obj = _elf32(b"\x00acme long member text\x00", ["acme_wifi_start"])
    archive = _ar([("libacme.o", obj), ("acme_wifi_very_long_member_name.o", b"x")])
    got = list(bs.iter_ar(archive))
    assert [n for n, _ in got] == ["libacme.o", "acme_wifi_very_long_member_name.o"]
    assert got[0][1] == obj


def test_ar_reader_ignores_bytes_that_are_not_an_archive():
    assert list(bs.iter_ar(b"not an archive at all")) == []


def test_elf_features_are_rodata_strings_and_global_functions():
    obj = _elf32(b"\x00acme wifi link up\x00ab\x00\x00acme wifi link up\x00", ["acme_wifi_start", "acme_wifi_stop"])
    feats = bs.elf_features(obj)
    assert ("string", "acme wifi link up") in feats
    assert ("symbol", "acme_wifi_start") in feats and ("symbol", "acme_wifi_stop") in feats
    # too short for a feature ('ab') is dropped
    assert ("string", "ab") not in feats


def test_elf_features_reject_what_is_not_a_little_endian_elf():
    assert bs.elf_features(b"\x7fELF\x01\x02") is None
    assert bs.elf_features(b"plain text, not an object file at all") is None


def test_submodules_name_each_library_by_its_repository():
    text = ('[submodule "components/acme_wifi/lib"]\n'
            "\tpath = components/acme_wifi/lib\n"
            "\turl = https://github.com/acme/acme-wifi-lib.git\n")
    assert bs._submodules(text) == {"components/acme_wifi/lib": "acme-wifi-lib"}


def _zip_with_libs(path: Path, top: str = "esp-idf-v9.9.9") -> None:
    wifi = _ar([("libacme_net.o", _elf32(b"\x00acme wifi radio ready\x00", ["acme_wifi_radio_on"]))])
    phy = _ar([("libacme_phy.o", _elf32(b"\x00acme phy calibration done\x00", ["acme_phy_cal"]))])
    members = {
        f"{top}/.gitmodules": ('[submodule "components/acme_wifi/lib"]\n\tpath = components/acme_wifi/lib\n'
                               "\turl = https://github.com/acme/acme-wifi-lib.git\n").encode("ascii"),
        f"{top}/components/acme_wifi/lib/esp32/libacme_wifi.a": wifi,
        f"{top}/components/acme_wifi/lib/esp32c3/libacme_wifi.a": wifi,
        f"{top}/components/acme_phy/lib/esp32c3/libacme_phy.a": phy,
        f"{top}/components/acme_phy/src/phy.c": b"int x;\n",
    }
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)


def test_index_zip_libs_names_upstream_projects_and_records_chips(tmp_path):
    zpath = tmp_path / "esp-idf-v9.9.9.zip"
    _zip_with_libs(zpath)
    feats, libs = bs.index_zip_libs(zpath)
    assert set(feats) == {"acme-wifi-lib", "acme_phy"}
    assert ("symbol", "acme_wifi_radio_on") in feats["acme-wifi-lib"]
    assert ("string", "acme phy calibration done") in feats["acme_phy"]
    assert libs["acme-wifi-lib"]["chips"] == ["esp32", "esp32c3"]
    assert libs["acme_phy"]["chips"] == ["esp32c3"]
    assert libs["acme-wifi-lib"]["archives"] == [
        "components/acme_wifi/lib/esp32/libacme_wifi.a", "components/acme_wifi/lib/esp32c3/libacme_wifi.a"]


def _tarball(path: Path, top: str = "esp-idf-v9.9.9") -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in {
            f"{top}/components/acme_net/src/net.c": b'static const char *TAG = "acme_net";\n'
                                                    b'void acme_net_start(void)\n{\n'
                                                    b'    ESP_LOGI(TAG, "acme network stack ready");\n}\n',
        }.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    path.write_bytes(buf.getvalue())


def test_release_index_takes_library_features_unique_within_the_release(tmp_path):
    cache, out = tmp_path / "cache", tmp_path / "out"
    (cache / "src").mkdir(parents=True)
    (cache / "zip").mkdir(parents=True)
    _tarball(cache / "src" / "esp-idf-v9.9.9.tar.gz")
    _zip_with_libs(cache / "zip" / "esp-idf-v9.9.9.zip")
    doc = bs.index_release("esp-idf", "v9.9.9", cache, out, keep=True)
    comps = doc["components"]
    assert "acme-wifi-lib" in comps and "acme_phy" in comps and "acme_net" in comps
    assert ["symbol", "acme_wifi_radio_on"] in comps["acme-wifi-lib"]
    assert doc["libraries"]["acme-wifi-lib"]["chips"] == ["esp32", "esp32c3"]
    # the written index is canonical: a second read gives the same document
    again = json.loads((out / "releases" / "esp-idf-9.9.9.json").read_text(encoding="utf-8"))
    assert again == doc


ACME_WEST = """manifest:
  defaults:
    remote: upstream

  remotes:
    - name: upstream
      url-base: https://github.com/acme-org
    - name: side
      url-base: https://example.org/git

  group-filter: [-optional]

  projects:
    - name: acme_hal
      revision: 0123456789abcdef0123456789abcdef01234567
      path: modules/hal/acme
    - name: acme_opt
      revision: 89abcdef0123456789abcdef0123456789abcdef
      path: modules/opt/acme
      groups:
        - optional
    - name: acme_side
      remote: side
      revision: v1.2.3
      path: modules/side
    - name: acme_fs
      repo-path: fs-repo
      revision: v2.0.0
      path: modules/fs/acme
"""


def test_west_manifest_parses_remotes_groups_and_projects():
    west = bs.west_manifest(ACME_WEST)
    assert west["default_remote"] == "upstream"
    assert west["remotes"] == {"side": "https://example.org/git", "upstream": "https://github.com/acme-org"}
    assert west["group_filter"] == ["-optional"]
    names = [p["name"] for p in west["projects"]]
    assert names == ["acme_hal", "acme_opt", "acme_side", "acme_fs"]
    assert west["projects"][1]["groups"] == ["optional"]
    assert west["projects"][3]["repo-path"] == "fs-repo"


def test_module_plan_uses_default_groups_and_github_archives_only():
    plan = {m["name"]: m for m in bs.module_plan(bs.west_manifest(ACME_WEST))}
    assert set(plan) == {"acme_fs", "acme_hal", "acme_side"}  # acme_opt is in a disabled group
    rev = "0123456789abcdef0123456789abcdef01234567"
    assert plan["acme_hal"]["url"] == f"https://github.com/acme-org/acme_hal/archive/{rev}.tar.gz"
    assert plan["acme_fs"]["url"] == "https://github.com/acme-org/fs-repo/archive/v2.0.0.tar.gz"
    assert plan["acme_side"]["skipped"] == "remote is not a GitHub repository"


class _Resp:
    def __init__(self, data: bytes):
        self._buf = io.BytesIO(data)

    def read(self, n: int) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_module_archive_over_the_cap_is_refused_and_leaves_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(bs.urllib.request, "urlopen", lambda req, timeout=0: _Resp(b"x" * 5000))
    dest = tmp_path / "big.tar.gz"
    try:
        bs.fetch_capped("https://github.com/acme-org/big/archive/v1.tar.gz", dest, 1000)
    except bs.TooLarge:
        pass
    else:
        raise AssertionError("expected TooLarge")
    assert not dest.exists() and not dest.with_name(dest.name + ".part").exists()


def _module_tgz(path: Path, top: str = "acme_hal-0123") -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b'static const char *TAG = "acme_hal";\nvoid acme_hal_reset(void)\n{\n' \
               b'    LOG("acme hal bus reset done");\n}\n'
        ti = tarfile.TarInfo(f"{top}/drivers/hal.c")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    path.write_bytes(buf.getvalue())


def test_zephyr_release_index_takes_modules_by_manifest_name(tmp_path, monkeypatch):
    def offline(req, timeout=0):
        raise OSError("offline test: only cached archives are read")

    monkeypatch.setattr(bs.urllib.request, "urlopen", offline)
    cache, out = tmp_path / "cache", tmp_path / "out"
    (cache / "src").mkdir(parents=True)
    (cache / "mod").mkdir(parents=True)
    top = "zephyr-9.9.8"
    tree = {
        f"{top}/west.yml": ACME_WEST.encode("ascii"),
        f"{top}/kernel/sched.c": b'void z_sched_init(void)\n{\n    printk("acme kernel scheduler ready");\n}\n',
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in tree.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    (cache / "src" / "zephyr-v9.9.8.tar.gz").write_bytes(buf.getvalue())
    _module_tgz(cache / "mod" / "acme_hal-0123456789abcdef0123456789abcdef01234567.tar.gz")
    doc = bs.index_release("zephyr", "v9.9.8", cache, out, keep=True)
    assert "acme_hal" in doc["components"]
    assert ["string", "acme hal bus reset done"] in doc["components"]["acme_hal"]
    assert doc["modules"]["acme_hal"]["source_files"] == 1
    assert doc["modules"]["acme_side"]["skipped"] == "remote is not a GitHub repository"
    assert "acme_opt" not in doc["modules"]


def test_library_and_its_own_component_are_one_claimant_for_uniqueness():
    per = {
        "acme_wifi": {("string", "acme radio ready"), ("string", "acme shared key"), ("symbol", "acme_wifi_on")},
        "acme-wifi-lib": {("string", "acme radio ready"), ("string", "acme shared key"), ("string", "acme lib only")},
        "acme_nvs": {("string", "acme shared key"), ("string", "acme nvs only")},
    }
    kept = bs.uniqueness(per, {"acme-wifi-lib": "acme_wifi"})
    # the library and the source of its component share two strings: both keep them
    assert ["string", "acme radio ready"] in kept["acme_wifi"] and ["string", "acme radio ready"] in kept["acme-wifi-lib"]
    # a string that another component also carries is not unique to the Wi-Fi group: dropped from all of them
    assert ["string", "acme shared key"] not in kept.get("acme_nvs", []) and "acme_nvs" in kept
    assert ["string", "acme shared key"] not in kept["acme_wifi"]
    # without the grouping the library is a second rival (the earlier behaviour)
    flat = bs.uniqueness(per)
    assert ["string", "acme radio ready"] not in flat.get("acme_wifi", [])


def test_two_libraries_of_one_component_are_two_claimants():
    # the Bluetooth libraries of two chips sit in one IDF directory and share a string: it is evidence for neither
    per = {
        "acme_bt": {("string", "acme bt source only")},
        "acme-bt-lib": {("string", "acme chip link"), ("string", "acme bt lib only")},
        "acme-bt-lib-2": {("string", "acme chip link"), ("string", "acme second lib only")},
    }
    kept = bs.uniqueness(per, {"acme-bt-lib": "acme_bt", "acme-bt-lib-2": "acme_bt"})
    assert ["string", "acme chip link"] not in kept.get("acme-bt-lib", [])
    assert ["string", "acme chip link"] not in kept.get("acme-bt-lib-2", [])
    assert ["string", "acme bt lib only"] in kept["acme-bt-lib"]


def test_pack_carries_the_library_records(tmp_path):
    cache, out = tmp_path / "cache", tmp_path / "out"
    (cache / "src").mkdir(parents=True)
    (cache / "zip").mkdir(parents=True)
    _tarball(cache / "src" / "esp-idf-v9.9.9.tar.gz")
    _zip_with_libs(cache / "zip" / "esp-idf-v9.9.9.zip")
    bs.index_release("esp-idf", "v9.9.9", cache, out, keep=True)
    m = bs.build_pack(out, tmp_path / "pack.json.xz")
    import lzma
    pack = json.loads(lzma.decompress((tmp_path / "pack.json.xz").read_bytes()))
    rel = pack["releases"]["esp-idf/9.9.9"]
    assert rel["libraries"]["acme_phy"]["archives"] == ["components/acme_phy/lib/esp32c3/libacme_phy.a"]
    assert m["pack_sha256"] == pack["pack_sha256"]
