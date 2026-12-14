"""Database packs in the store are asked by key for every image, whatever its os-release says (knowledge-pack
plan W1/W2), and a file several distributions install byte for byte is resolved by the image's other files."""

from __future__ import annotations

import hashlib
from pathlib import Path

from firmbom.knowledge import kbpack
from firmbom.knowledge import known_files
from firmbom.knowledge import packs
from firmbom.scan import scan

from test_build_paths import _tar
from test_known_files import ELF

LIB = ELF + b"\x00acme shared rendering code\x00" + bytes(600)
OWN = [ELF + f"\x00acme own tool {i}\x00".encode() + bytes(600) for i in range(4)]


def _entry(name: str, version: str, ns: str, file: str) -> dict:
    return {"name": name, "version": version, "type": "deb", "namespace": ns, "file": file}


def _db_pack(path: Path, ns: str, release: str, files: dict[bytes, dict]) -> Path:
    """A database pack of invented packages, with the builder's notes for its distribution."""
    db = known_files.empty()
    for data, entry in files.items():
        db["files"][hashlib.sha256(data).hexdigest()] = entry
    with kbpack.PackWriter(path, generator="test", notes={"distro": ns, "release": release, "arch": "arm64"}) as w:
        w.add_db(db)
    return path


def _store(tmp: Path, *pack_paths: Path) -> Path:
    store = tmp / "store"
    for p in pack_paths:
        packs.add(p, "known-files", store)
    return store


def _comps(res) -> dict:
    return {c.name: c for c in res.components}


def test_read_pack_takes_the_distribution_from_a_database_packs_notes(tmp_path: Path):
    p = _db_pack(tmp_path / "debian-bookworm-arm64.kb", "debian", "bookworm", {LIB: _entry("libacme", "1-1",
                                                                                            "debian", "libacme.so")})
    info = packs.read_pack(p)
    assert info == {"kind": "known-files", "distribution": {"namespace": "debian", "release": "bookworm",
                                                            "version": "12", "arch": "arm64"}}
    # an unknown code name keeps the release as the version (Alpine and OpenWrt name releases by number)
    q = _db_pack(tmp_path / "acme-3.2-arm64.kb", "acmeos", "3.2", {LIB: _entry("libacme", "1-1", "acmeos", "x")})
    assert packs.read_pack(q)["distribution"]["version"] == "3.2"


def test_a_database_pack_names_files_of_an_image_without_os_release(tmp_path: Path):
    p = _db_pack(tmp_path / "acmeos-rel7-arm64.kb", "acmeos", "rel7",
                 {LIB: _entry("libacme", "4.7.2-1", "acmeos", "libacme.so")})
    store = _store(tmp_path, p)
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacme.so": LIB})  # no os-release at all: firmware rarely has one
    res = scan(img, tmp_path / "w", isolate=False, pack_dir=store)
    c = _comps(res).get("libacme")
    assert c is not None and c.version == "4.7.2-1"
    used = res.info["packs"]["used"]
    assert [(u["name"], u["selection"], u["keys_found"]) for u in used] == [("acmeos-rel7-arm64.kb", "by key", 1)]
    assert res.info["packs"]["keys_asked"] == 1


def test_a_database_pack_is_asked_even_when_os_release_names_another_distribution(tmp_path: Path):
    p = _db_pack(tmp_path / "acmeos-rel7-arm64.kb", "acmeos", "rel7",
                 {LIB: _entry("libacme", "4.7.2-1", "acmeos", "libacme.so")})
    store = _store(tmp_path, p)
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacme.so": LIB, "/etc/os-release": b'ID=zenith\nVERSION_ID="2"\n'})
    res = scan(img, tmp_path / "w", isolate=False, pack_dir=store)
    assert _comps(res)["libacme"].version == "4.7.2-1"


def test_a_shared_file_takes_the_distribution_the_images_other_files_show(tmp_path: Path):
    acme = {LIB: _entry("libacme", "1.2-1", "acmeos", "libacme.so")}
    acme.update({b: _entry(f"acmetool{i}", "1.0-1", "acmeos", f"tool{i}") for i, b in enumerate(OWN)})
    zen = {LIB: _entry("libacme", "1.2-1zen1", "zenith", "libacme.so")}
    store = _store(tmp_path, _db_pack(tmp_path / "acmeos-rel7-arm64.kb", "acmeos", "rel7", acme),
                   _db_pack(tmp_path / "zenith-rel2-arm64.kb", "zenith", "rel2", zen))
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacme.so": LIB, **{f"/usr/bin/tool{i}": b for i, b in enumerate(OWN)}})
    res = scan(img, tmp_path / "w", isolate=False, pack_dir=store)
    c = _comps(res)["libacme"]
    assert c.version == "1.2-1" and "deb/acmeos/libacme" in (c.purl or "")
    assert "acmeos" in c.properties["firmbom:namespace_basis"]


def test_a_shared_file_with_no_distribution_shown_is_named_without_release(tmp_path: Path):
    store = _store(tmp_path,
                   _db_pack(tmp_path / "acmeos-rel7-arm64.kb", "acmeos", "rel7",
                            {LIB: _entry("libacme", "1.2-1", "acmeos", "libacme.so")}),
                   _db_pack(tmp_path / "zenith-rel2-arm64.kb", "zenith", "rel2",
                            {LIB: _entry("libacme", "1.2-1zen1", "zenith", "libacme.so")}))
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacme.so": LIB})
    res = scan(img, tmp_path / "w", isolate=False, pack_dir=store)
    c = _comps(res)["libacme"]
    assert c.version is None and "acmeos" not in (c.purl or "") and "zenith" not in (c.purl or "")
    assert c.properties["firmbom:namespace_candidates"] == "acmeos, zenith"
    assert c.properties["firmbom:possible_versions"] == "1.2-1, 1.2-1zen1"


def test_two_different_packages_with_the_same_bytes_name_neither(tmp_path: Path):
    store = _store(tmp_path,
                   _db_pack(tmp_path / "acmeos-rel7-arm64.kb", "acmeos", "rel7",
                            {LIB: _entry("libacme", "1.2-1", "acmeos", "libacme.so")}),
                   _db_pack(tmp_path / "zenith-rel2-arm64.kb", "zenith", "rel2",
                            {LIB: _entry("libother", "3-1", "zenith", "libacme.so")}))
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacme.so": LIB})
    res = scan(img, tmp_path / "w", isolate=False, pack_dir=store)
    names = _comps(res)
    assert "libother" not in names and (names.get("libacme") is None or names["libacme"].version is None)


def test_verify_and_packset_see_database_packs(tmp_path: Path):
    p = _db_pack(tmp_path / "src" / "acmeos-rel7-arm64.kb" if (tmp_path / "src").mkdir() is None else None,
                 "acmeos", "rel7", {LIB: _entry("libacme", "1-1", "acmeos", "libacme.so")})
    out = tmp_path / "set.json"
    assert packs.make_packset([p.parent], out)["packs"] == 1
    store = tmp_path / "store"
    got = packs.pull(str(out), store)
    assert got[0]["distribution"]["namespace"] == "acmeos"
    assert packs.verify(store)["ok"] is True
    (store / "stray.kb").write_bytes(p.read_bytes())
    assert packs.verify(store)["untracked"] == ["stray.kb"]
