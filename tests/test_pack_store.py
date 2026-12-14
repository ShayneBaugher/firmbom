"""The pack store (K6): pull, add, verify, the reproducible manifest, and the default selection a scan makes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from firmbom.knowledge import known_files
from firmbom.knowledge import packs
from firmbom.cli import main
from firmbom.knowledge.packs import PackError
from firmbom.scan import scan

from test_build_paths import _tar
from test_known_files import ACMELIB, ACMETOOL

OS_RELEASE_7 = b'ID=acmeos\nVERSION_ID="7.1"\nNAME="Acme OS"\n'


def _kf_pack(path: Path, release: str, version: str, arch: str = "arm64", member: bytes = ACMELIB,
             name: str = "libacmerender") -> Path:
    """A known-file pack of invented packages: the bytes of ``member`` are installed by ``name`` at ``version``."""
    doc = {"format": known_files.FORMAT,
           "files": {hashlib.sha256(member).hexdigest(): {"name": name, "version": version, "type": "deb",
                                                          "namespace": "acmeos", "file": "librender.so"}},
           "distribution": {"namespace": "acmeos", "release": f"rel{release}", "version": release, "arch": arch}}
    path.write_text(json.dumps(doc, indent=1, sort_keys=True), encoding="utf-8")
    return path


def _image(path: Path, os_release: bytes | None = OS_RELEASE_7) -> Path:
    files = {"/usr/lib/librender.so": ACMELIB, "/usr/bin/acmetool": ACMETOOL}
    if os_release is not None:
        files["/etc/os-release"] = os_release
    _tar(path, files)
    return path


def _packs_dir(root: Path) -> Path:
    d = root / "packs"
    d.mkdir(parents=True, exist_ok=True)
    _kf_pack(d / "acmeos-7.1-arm64.json", "7.1", "4.7.2-1")
    _kf_pack(d / "acmeos-8.0-arm64.json", "8.0", "5.0-1")
    return d


def _manifest(root: Path, packs_dir: Path) -> Path:
    out = root / "manifest.json"
    assert packs.make_packset([packs_dir], out)["packs"] == 2
    return out


def test_pull_from_a_local_manifest_installs_and_a_mismatch_installs_nothing(tmp_path: Path):
    d = _packs_dir(tmp_path)
    manifest = _manifest(tmp_path, d)
    store = tmp_path / "store"
    got = packs.pull(str(manifest), store)
    assert [e["name"] for e in got] == ["acmeos-7.1-arm64.json", "acmeos-8.0-arm64.json"]
    assert all(e["kind"] == "known-files" and len(e["sha256"]) == 64 for e in got)
    assert packs.verify(store)["ok"] is True
    # a second store fed a manifest whose second pack has the wrong sha256: nothing is installed
    doc = json.loads(manifest.read_text(encoding="utf-8"))
    doc["packs"][1]["sha256"] = "0" * 64
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(doc), encoding="utf-8")
    fresh = tmp_path / "fresh"
    with pytest.raises(PackError, match="nothing was installed"):
        packs.pull(str(bad), fresh)
    assert not fresh.exists() or not any(fresh.iterdir())
    # and a failure in an existing store leaves its index and packs as they were
    before = (store / "store.json").read_bytes()
    with pytest.raises(PackError):
        packs.pull(str(bad), store)
    assert (store / "store.json").read_bytes() == before
    assert not [p for p in store.iterdir() if p.name.startswith(".stage-")]


def test_size_mismatch_and_a_pack_of_another_kind_are_refused(tmp_path: Path):
    d = _packs_dir(tmp_path)
    manifest = _manifest(tmp_path, d)
    doc = json.loads(manifest.read_text(encoding="utf-8"))
    doc["packs"][0]["size"] += 1
    bad = tmp_path / "size.json"
    bad.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(PackError, match="sha256 or size"):
        packs.pull(str(bad), tmp_path / "s1")
    doc = json.loads(manifest.read_text(encoding="utf-8"))
    doc["packs"][0]["kind"] = "code"
    bad.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(PackError, match="is a known-files pack"):
        packs.pull(str(bad), tmp_path / "s2")


def test_store_json_is_deterministic(tmp_path: Path):
    d = _packs_dir(tmp_path)
    manifest = _manifest(tmp_path, d)
    a, b = tmp_path / "a", tmp_path / "b"
    packs.pull(str(manifest), a)
    packs.pull(str(manifest), b)
    assert (a / "store.json").read_bytes() == (b / "store.json").read_bytes()
    doc = json.loads((a / "store.json").read_text(encoding="utf-8"))
    assert doc["format"] == packs.STORE_FORMAT
    assert [p["distribution"]["version"] for p in doc["packs"]] == ["7.1", "8.0"]
    assert "tmp" not in (a / "store.json").read_text(encoding="utf-8")  # no machine path in the index


def test_manifest_is_reproducible_and_relative(tmp_path: Path):
    d = _packs_dir(tmp_path)
    m1 = tmp_path / "m1.json"
    packs.make_packset([d], m1)
    # the same packs (same names and bytes) in another directory, with the manifest beside them: the same bytes
    copy = tmp_path / "elsewhere" / "packs"
    copy.mkdir(parents=True)
    for p in d.glob("*.json"):
        (copy / p.name).write_bytes(p.read_bytes())
    m2 = tmp_path / "elsewhere" / "m2.json"
    packs.make_packset([copy], m2)
    assert hashlib.sha256(m1.read_bytes()).hexdigest() == hashlib.sha256(m2.read_bytes()).hexdigest()
    doc = json.loads(m1.read_text(encoding="utf-8"))
    assert all(p["path"] == "packs/" + p["name"] for p in doc["packs"])
    assert all(not Path(p["path"]).is_absolute() and ".." not in p["path"] for p in doc["packs"])


def test_a_manifest_path_that_escapes_is_refused(tmp_path: Path):
    m = tmp_path / "m.json"
    m.write_text(json.dumps({"format": packs.SET_FORMAT, "packs": [
        {"name": "x.json", "path": "../x.json", "sha256": "0" * 64, "size": 1, "kind": "known-files"}]}), encoding="utf-8")
    with pytest.raises(PackError, match="inside the manifest"):
        packs.pull(str(m), tmp_path / "s")


def test_add_verify_and_a_changed_pack(tmp_path: Path):
    d = _packs_dir(tmp_path)
    store = tmp_path / "store"
    e = packs.add(d / "acmeos-7.1-arm64.json", "known-files", store)
    assert e["version"] == e["sha256"][:12] and e["source"] == "local"
    with pytest.raises(PackError, match="not code"):
        packs.add(d / "acmeos-7.1-arm64.json", "code", store)
    assert packs.verify(store)["ok"] is True
    (store / "acmeos-7.1-arm64.json").write_text("{}", encoding="utf-8")
    res = packs.verify(store)
    assert res["ok"] is False and res["packs"][0]["problem"].startswith("changed")
    (store / "stray.json").write_text("{}", encoding="utf-8")
    assert packs.verify(store)["untracked"] == ["stray.json"]


def test_default_selection_loads_the_matching_release_and_records_the_rest(tmp_path: Path):
    d = _packs_dir(tmp_path)
    store = tmp_path / "store"
    packs.pull(str(_manifest(tmp_path, d)), store)
    img = _image(tmp_path / "img.tar")
    r = scan(img, tmp_path / "w", isolate=False, pack_dir=store)
    owner = next(c for c in r.components if any(f.endswith("/librender.so") for f in c.files))
    assert (owner.name, owner.version) == ("libacmerender", "4.7.2-1")  # the 7.1 pack, not the 8.0 one
    used = r.info["packs"]["used"]
    assert [u["name"] for u in used] == ["acmeos-7.1-arm64.json"]
    assert used[0]["kind"] == "known-files" and used[0]["version"] and len(used[0]["sha256"]) == 64
    skipped = {s["name"]: s["reason"] for s in r.info["packs"]["skipped"]}
    assert "release 8.0" in skipped["acmeos-8.0-arm64.json"]
    assert r.info["packs"]["image"] == {"namespace": "acmeos", "release": "7.1",
                                        "architectures": ["aarch64", "arm64"]}


def test_a_point_release_matches_and_another_architecture_is_skipped(tmp_path: Path):
    d = tmp_path / "packs"
    d.mkdir()
    _kf_pack(d / "acmeos-7.1-amd64.json", "7.1", "4.7.2-1", arch="amd64")
    _kf_pack(d / "acmeos-7.1-arm64.json", "7.1", "4.7.2-1")
    store = tmp_path / "store"
    packs.pull(str(_manifest(tmp_path, d)), store)
    img = _image(tmp_path / "img.tar", os_release=b'ID=acmeos\nVERSION_ID="7.1.3"\n')  # a point release of 7.1
    r = scan(img, tmp_path / "w", isolate=False, pack_dir=store)
    assert [u["name"] for u in r.info["packs"]["used"]] == ["acmeos-7.1-arm64.json"]
    skipped = {s["name"]: s["reason"] for s in r.info["packs"]["skipped"]}
    assert "architecture amd64" in skipped["acmeos-7.1-amd64.json"]


def test_no_os_release_and_no_packs_flag(tmp_path: Path):
    d = _packs_dir(tmp_path)
    store = tmp_path / "store"
    packs.pull(str(_manifest(tmp_path, d)), store)
    img = _image(tmp_path / "bare.tar", os_release=None)
    r = scan(img, tmp_path / "w", isolate=False, pack_dir=store)
    assert r.info["packs"]["used"] == []
    assert r.info["packs"]["skipped"] and all("os-release" in s["reason"] for s in r.info["packs"]["skipped"])
    img2 = _image(tmp_path / "img2.tar")
    off = scan(img2, tmp_path / "w2", isolate=False, pack_dir=store, no_packs=True)
    assert off.info["packs"] == {"disabled": "--no-packs", "used": [], "skipped": []}
    assert not any(c.name == "libacmerender" for c in off.components)


def test_scan_cli_writes_info_packs_and_cdx_properties(tmp_path: Path):
    d = _packs_dir(tmp_path)
    store = tmp_path / "store"
    packs.pull(str(_manifest(tmp_path, d)), store)
    img = _image(tmp_path / "img.tar")
    out = tmp_path / "out"
    assert main(["scan", str(img), "-o", str(out), "-f", "json", "cyclonedx", "--no-isolate",
                 "--pack-dir", str(store)]) == 0
    doc = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    assert [u["name"] for u in doc["info"]["packs"]["used"]] == ["acmeos-7.1-arm64.json"]
    cdx = json.loads((out / "sbom.cdx.json").read_text(encoding="utf-8"))
    props = cdx["metadata"]["properties"]
    pack_props = [p["value"] for p in props if p["name"] == "firmbom:pack"]
    assert len(pack_props) == 1 and pack_props[0].startswith("acmeos-7.1-arm64.json kind=known-files")
    assert any(p["name"] == "firmbom:pack-skipped" and "acmeos-8.0" in p["value"] for p in props)
    assert not any(p["name"] == "firmbom:scan:packs" for p in props)
    assert str(store) not in (out / "scan.json").read_text(encoding="utf-8")  # no store path in outputs


def test_known_files_option_is_recorded_and_a_store_copy_of_it_is_not_loaded_twice(tmp_path: Path):
    d = _packs_dir(tmp_path)
    store = tmp_path / "store"
    packs.pull(str(_manifest(tmp_path, d)), store)
    img = _image(tmp_path / "img.tar")
    explicit = d / "acmeos-7.1-arm64.json"
    kb = known_files.load(explicit)
    r = scan(img, tmp_path / "w", isolate=False, known_files=kb, pack_dir=store, known_paths=[explicit])
    used = {u["name"]: u for u in r.info["packs"]["used"]}
    assert used["acmeos-7.1-arm64.json"]["version"] == "explicit"
    skipped = {s["name"]: s["reason"] for s in r.info["packs"]["skipped"]}
    assert "same bytes" in skipped["acmeos-7.1-arm64.json"]


def test_the_cli_refuses_an_unknown_pack_kind(tmp_path: Path):
    d = _packs_dir(tmp_path)
    assert main(["kb", "add", str(d / "acmeos-7.1-arm64.json"), "--kind", "sdk",
                 "--pack-dir", str(tmp_path / "s")]) == 2
    assert main(["kb", "pull", str(tmp_path / "missing.json"), "--pack-dir", str(tmp_path / "s")]) == 2
    img = _image(tmp_path / "img.tar")
    assert main(["scan", str(img), "-o", str(tmp_path / "o"), "-f", "json", "--pack-dir",
                 str(tmp_path / "nowhere")]) == 2
    assert main(["kb", "verify", "--pack-dir", str(tmp_path / "empty")]) == 0
    assert main(["kb", "list", "--pack-dir", str(tmp_path / "empty")]) == 0
