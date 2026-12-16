"""RAR volume sets that are members of a container (``handlers/eng5_rarset.py``) and on disk through the engine's sibling
list (``rar.volume_pattern``)."""

from __future__ import annotations

import random
import struct
import zipfile
from pathlib import Path

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import eng5_rarset
from firmbom.extract.handlers.rar import Rar, volume_name, volume_pattern

FIX = Path(__file__).parent / "fixtures" / "rar"
SINGLE = sorted(FIX.glob("test_rar_multivolume_single_file.part*.rar"))
SOLID5 = sorted(FIX.glob("test_read_format_rar5_multiarchive_solid.part*.rar"))


def _scan(tmp_path: Path, target: Path, d: bool = False):
    ex = Extractor(tmp_path / "w", isolate=False)
    return ex.scan_dir(target) if d else ex.scan(target)


def _zip(tmp_path: Path, parts: list[Path], rename=None) -> Path:
    zp = tmp_path / "release.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_STORED) as z:
        for p in parts:
            z.writestr(f"disc/{rename(p.name) if rename else p.name}", p.read_bytes())
    return zp


def _files(tree, under: str):
    return [n for n in tree.nodes if n.path.startswith(under) and n.kind == "file"]


def test_volume_names_follow_the_disk_rule_without_a_disk():
    have = {"a.rar", "a.r00", "a.r01"}.__contains__
    assert volume_name("a.rar", 1, have) == "a.r00"
    assert volume_name("a.r00", 1, have) == "a.r01"
    assert volume_name("a.r01", 1, have) is None
    assert volume_name("a.r00", -1, have) == "a.rar"
    assert volume_name("a.part09.rar", 1, {"a.part10.rar"}.__contains__) == "a.part10.rar"
    assert volume_name("a.part1.rar", -1, lambda n: True) is None
    assert volume_name("a.r99", 1, {"a.s00"}.__contains__) == "a.s00"
    assert volume_pattern("x.part1.rar") == r"x\.part\d+\.rar"
    assert volume_pattern("x.txt") is None


def test_volumes_in_a_zip_are_joined_and_opened(tmp_path):
    assert len(SINGLE) == 3
    tree = _scan(tmp_path, _zip(tmp_path, SINGLE))
    sets = [n for n in tree.nodes if n.path.endswith(".rarset")]
    assert len(sets) == 1 and sets[0].fmt == "rar-volume-set"
    assert sets[0].meta["joined_from"] == [f"disc/{p.name}" for p in SINGLE]
    inner = [n for n in _files(tree, sets[0].path + "/")]
    assert len(inner) == 1 and inner[0].size > 7000
    # the same file, read the way the handler reads volumes on disk
    d = tmp_path / "ondisk"
    d.mkdir()
    for p in SINGLE:
        (d / p.name).write_bytes(p.read_bytes())
    disk = _scan(tmp_path / "x", d / SINGLE[0].name)
    disk_files = [n for n in disk.nodes if n.kind == "file" and n.parent is not None and n.size and n.size > 7000]
    assert [n.sha256 for n in disk_files] == [inner[0].sha256]
    assert not any(w for n in tree.nodes for w in n.meta.get("warnings", []))
    vols = [n for n in tree.nodes if n.path.endswith(".rar")]
    assert len(vols) == 3 and all(n.meta["opened_through"] == sets[0].path.split("/", 1)[1] for n in vols)


def test_solid_rar5_volumes_in_a_scanned_directory(tmp_path):
    assert len(SOLID5) == 4
    d = tmp_path / "rel"
    d.mkdir()
    for p in SOLID5:
        (d / p.name).write_bytes(p.read_bytes())
    tree = _scan(tmp_path, d, d=True)
    sets = [n for n in tree.nodes if n.path.endswith(".rarset")]
    assert len(sets) == 1
    names = [n.path.rsplit("/", 1)[-1] for n in _files(tree, sets[0].path + "/")]
    assert "elf-Linux-ARMv7-ls" in names
    elf = [n for n in _files(tree, sets[0].path + "/") if n.path.endswith("elf-Linux-ARMv7-ls")][0]
    assert elf.size == 90808
    assert not any("mismatch" in w for n in tree.nodes for w in n.meta.get("warnings", []))


REF = Path(__file__).parent / "fixtures" / "eng5"
REF_SHA = {  # sha256sum of the files the sets were made from (see fixtures/eng5/README.md)
    "alpha.txt": "19517f75543c18c6d423d656f920e9ebc9b11b44d21bd8b77f6c4e5d6cb9b505",
    "beta.bin": "fb2ec9e9c25b77d97abe743e3e0c42d88086e69ba4fb40097645a3c2fa962e5b",
    "gamma.cfg": "6d0a919308f915f3b90248be1d1a723b3dece4c001bfe5fa345f3700beffa9ac",
}


def test_reference_sets_made_by_rar_give_the_source_files_back(tmp_path):
    for prefix in ("r5", "r4"):  # r5: not solid, r4: solid
        parts = sorted(REF.glob(f"{prefix}.part*.rar"))
        assert len(parts) == 4
        (tmp_path / prefix).mkdir()
        tree = _scan(tmp_path / prefix, _zip(tmp_path / prefix, parts))
        (rs,) = [n for n in tree.nodes if n.path.endswith(".rarset")]
        got = {n.path.rsplit("/", 1)[-1]: n.sha256 for n in _files(tree, rs.path + "/")}
        assert got == REF_SHA
        assert not any(w for n in tree.nodes for w in n.meta.get("warnings", []))
    # the first volume alone is not a complete set: on disk it follows the others by name, and says so when they are gone
    d = tmp_path / "alone"
    d.mkdir()
    (d / "r5.part01.rar").write_bytes((REF / "r5.part01.rar").read_bytes())
    tree = _scan(tmp_path / "w2", d / "r5.part01.rar")
    assert any("missing" in w for n in tree.nodes for w in n.meta.get("warnings", []))


def test_reference_set_on_disk_is_the_same_as_in_a_container(tmp_path):
    d = tmp_path / "disk"
    d.mkdir()
    for p in sorted(REF.glob("r5.part*.rar")):
        (d / p.name).write_bytes(p.read_bytes())
    tree = _scan(tmp_path, d / "r5.part01.rar")
    got = {n.path.rsplit("/", 1)[-1]: n.sha256 for n in tree.nodes if n.parent is not None and n.kind == "file"}
    assert got == REF_SHA


def test_a_missing_volume_joins_what_is_there_and_reports_the_rest(tmp_path):
    tree = _scan(tmp_path, _zip(tmp_path, [SINGLE[0], SINGLE[1]]))
    sets = [n for n in tree.nodes if n.path.endswith(".rarset")]
    assert len(sets) == 1 and len(sets[0].meta["joined_from"]) == 2
    warns = [w for n in tree.nodes for w in n.meta.get("warnings", [])]
    assert any("not present" in w or "missing" in w for w in warns)


def test_a_lone_volume_is_not_a_set(tmp_path):
    tree = _scan(tmp_path, _zip(tmp_path, [SINGLE[0]]))
    assert not [n for n in tree.nodes if n.path.endswith(".rarset")]


def test_a_gap_in_the_numbering_stops_the_set(tmp_path):
    tree = _scan(tmp_path, _zip(tmp_path, [SINGLE[0], SINGLE[2]]))
    assert not [n for n in tree.nodes if n.path.endswith(".rarset")]


def test_a_non_rar_file_with_a_volume_name_is_ignored(tmp_path):
    zp = tmp_path / "x.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_STORED) as z:
        z.writestr("a.part1.rar", b"not a rar at all" * 10)
        z.writestr("a.part2.rar", b"not a rar either" * 10)
    tree = _scan(tmp_path, zp)
    assert not [n for n in tree.nodes if n.path.endswith(".rarset")]


def test_old_style_names_are_joined(tmp_path):
    ren = {SINGLE[0].name: "m.rar", SINGLE[1].name: "m.r00", SINGLE[2].name: "m.r01"}
    tree = _scan(tmp_path, _zip(tmp_path, SINGLE, rename=lambda n: ren[n]))
    sets = [n for n in tree.nodes if n.path.endswith("m.rarset")]
    assert len(sets) == 1 and sets[0].meta["joined_from"] == ["disc/m.rar", "disc/m.r00", "disc/m.r01"]


def test_the_scanned_input_uses_the_engine_sibling_list(tmp_path):
    d = tmp_path / "in"
    d.mkdir()
    for p in SINGLE:
        (d / p.name).write_bytes(p.read_bytes())
    names = Extractor._siblings(d / SINGLE[0].name, SINGLE[0].name, volume_pattern)
    assert names == [SINGLE[1].name, SINGLE[2].name]
    tree = _scan(tmp_path, d / SINGLE[0].name)
    assert tree.nodes[0].meta.get("format_info", {}).get("rar_volumes") == 3


def test_envelope_is_strict(tmp_path):
    h = eng5_rarset.RarSet()
    good = SINGLE[0].read_bytes()
    env = b"FBRARSET" + struct.pack("<II", 1, 1) + struct.pack("<Q", len(good)) + good
    import io
    assert h.probe(io.BytesIO(env), 0, len(env)) is not None
    for bad in (env[:-1], env + b"x", b"FBRARSET" + struct.pack("<II", 2, 1) + env[16:],
                b"FBRARSET" + struct.pack("<II", 1, 0) + env[16:],
                b"FBRARSET" + struct.pack("<II", 1, 1 << 30) + env[16:],
                b"FBRARSET" + struct.pack("<II", 1, 1) + struct.pack("<Q", 8) + b"notarar!"):
        assert h.probe(io.BytesIO(bad), 0, len(bad)) is None
    rnd = random.Random(5)
    for _ in range(200):
        blob = bytearray(env)
        for _ in range(rnd.randint(1, 6)):
            blob[rnd.randrange(len(blob))] = rnd.randrange(256)
        b = bytes(blob[:rnd.randint(16, len(blob))])
        m = h.probe(io.BytesIO(b), 0, len(b))
        if m is not None:  # a probe that accepts must also extract without raising anything but a handled error
            ctx = ExtractContext(BlobStore(tmp_path / "bl"), Limits(), tmp_path)
            p = tmp_path / "e.bin"
            p.write_bytes(b)
            h.extract(p, 0, len(b), ctx, m)


def test_handler_is_registered_and_does_not_shadow_rar():
    from firmbom.extract.registry import by_name
    assert by_name("rar-volume-set").priority > by_name("rar").priority
    assert issubclass(eng5_rarset.RarSet, Rar)
