"""OSTree static deltas are named, with the base commit they need (``arc_ostree.py``).

The repository is real ``ostree`` 2024.5 output (README in ``tests/fixtures/eng4``): two commits, a static delta between them
(``ostree static-delta generate --from=<first> <second>``) and a delta from nothing (``--empty``); only the two commit objects
and the ``deltas`` tree are kept, in ``ostree_deltas.zip``."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import arc_ostree as ao

FIX = Path(__file__).parent / "fixtures" / "eng4" / "ostree_deltas.zip"
FIRST = "fe79da69f7ce9fc65baa30cf31db6856709f34a21f98ac151509e9f7f73c5e4f"
SECOND = "c28fac04c47090c26affc8572dc392a1ff4d18356779c3a8e47e577e0289f7ea"
DIFF_DIR = "repo/deltas/_n/naaffOn8ZbqjDPMdtoVnCfNKIfmKwVFQnp9_c8Xk8-wo+sBMRwkMJq_8hXLcOSof9NGDVnecOo5H5XfgKJ9+o"
EMPTY_DIR = "repo/deltas/wo/+sBMRwkMJq_8hXLcOSof9NGDVnecOo5H5XfgKJ9+o"


def load() -> dict[str, bytes]:
    with zipfile.ZipFile(FIX) as z:
        return {n: z.read(n) for n in z.namelist()}


def scan(tmp: Path, files: dict[str, bytes]):
    zp = tmp / "update.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        for k, v in files.items():
            z.writestr(k, v)
    return Extractor(tmp / "w", isolate=False).scan(zp)


def delta_warnings(tree) -> list[str]:
    return [w for w in tree.nodes[0].meta.get("warnings", []) if "static delta" in w]


def report(tree) -> list[dict]:
    node = next(n for n in tree.nodes if n.path.endswith("repo-static-deltas.json"))
    return json.loads(tree.blob_path(node).read_text(encoding="utf-8"))["static_deltas"]


def test_directory_names_decode_to_the_commits():
    assert ao.delta_names("_n", "naaffOn8ZbqjDPMdtoVnCfNKIfmKwVFQnp9_c8Xk8-wo+sBMRwkMJq_8hXLcOSof9NGDVnecOo5H5XfgKJ9+o") == (FIRST, SECOND)
    assert ao.delta_names("wo", "+sBMRwkMJq_8hXLcOSof9NGDVnecOo5H5XfgKJ9+o") == ("", SECOND)
    assert ao.delta_names("ab", "short") is None
    assert ao.delta_names("wo", "+sBMRwkMJq_8hXLcOSof9NGDVnecOo5H5XfgKJ9+!") is None


def test_superblock_fields_match_ostrees_own_listing():
    info = ao.parse_superblock(load()[DIFF_DIR + "/superblock"])
    assert (info["from"], info["to"]) == (FIRST, SECOND)
    assert hashlib.sha256(info["commit"]).hexdigest() == SECOND
    assert info["parts"] == [{"checksum": hashlib.sha256(load()[DIFF_DIR + "/0"]).hexdigest(), "size": 1413,
                              "usize": 320367, "objects": 7}]
    assert info["fallback_objects"] == 0 and info["recursion_bytes"] == 0
    scratch = ao.parse_superblock(load()[EMPTY_DIR + "/superblock"])
    assert scratch["from"] == "" and scratch["parts"][0]["size"] == 20801 and scratch["parts"][0]["objects"] == 8


def test_both_deltas_are_named_with_their_base(tmp_path):
    tree = scan(tmp_path, load())
    warns = delta_warnings(tree)
    assert len(warns) == 2
    diff = next(w for w in warns if FIRST[:12] in w.split("->")[0])
    assert f"{FIRST[:12]} -> {SECOND[:12]}" in diff and "needs base commit fe79da69f7ce (present in this repository)" in diff
    assert "not applied" in diff and "1 part(s), 7 object(s)" in diff
    scratch = next(w for w in warns if w.startswith("ostree: static delta none"))
    assert "from nothing" in scratch
    rec = report(tree)
    assert [(r["from"], r["to"], r["base_in_repository"], r["status"]) for r in rec] == [
        (FIRST, SECOND, True, "named, not applied"), ("", SECOND, None, "named, not applied")]
    assert all(r["problems"] == [] for r in rec)


def test_a_base_commit_that_is_not_in_the_repository_is_said_so(tmp_path):
    files = {k: v for k, v in load().items() if not k.endswith(".commit") or SECOND[2:] in k}
    tree = scan(tmp_path, files)
    diff = next(w for w in delta_warnings(tree) if "-> " + SECOND[:12] in w and FIRST[:12] in w)
    assert "(not in this repository)" in diff
    assert [r["base_in_repository"] for r in report(tree)] == [False, None]


def test_a_changed_part_is_reported(tmp_path):
    files = load()
    part = bytearray(files[DIFF_DIR + "/0"])
    part[100] ^= 0xFF
    files[DIFF_DIR + "/0"] = bytes(part)
    tree = scan(tmp_path, files)
    assert any("part 0 does not match its checksum" in w for w in delta_warnings(tree))
    assert any("inconsistent" in r["status"] for r in report(tree))


def test_a_missing_part_and_a_short_part_are_reported(tmp_path):
    files = load()
    del files[DIFF_DIR + "/0"]
    files[EMPTY_DIR + "/0"] = files[EMPTY_DIR + "/0"][:5000]
    warns = delta_warnings(scan(tmp_path, files))
    assert any("part 0 is missing" in w for w in warns)
    assert any("part 0 has 5000 bytes" in w for w in warns)


@pytest.mark.parametrize("damage", ["cut", "flip", "signed", "empty"])
def test_a_damaged_superblock_is_named_from_its_directory_only(tmp_path, damage):
    files = load()
    sb = files[DIFF_DIR + "/superblock"]
    files[DIFF_DIR + "/superblock"] = {"cut": sb[:300], "flip": sb[:-3] + b"\xff\xff\xff", "signed": b"OSTSGNDT" + sb,
                                       "empty": b"x" * 10}[damage]
    tree = scan(tmp_path, files)
    warns = delta_warnings(tree)
    assert any("superblock not read" in w and "deltas/_n/" in w for w in warns)
    assert any(r["status"].startswith("superblock not read") and r["from"] == FIRST for r in report(tree))


def test_names_and_superblocks_that_disagree_are_reported(tmp_path):
    files = load()
    files[EMPTY_DIR + "/superblock"] = files[DIFF_DIR + "/superblock"]  # a delta from nothing holding a from-commit
    warns = delta_warnings(scan(tmp_path, files))
    assert any("directory name and superblock name different commits" in w for w in warns)


def test_files_that_only_look_like_a_delta_are_ignored(tmp_path):
    files = {"repo/deltas/ab/cd/superblock": bytes(range(256)) * 4, "repo/deltas/zz/notachecksum/superblock": b"x" * 100,
             "deltas/readme.txt": b"hello", "other/deltas/aa/bb/0": b"12345"}
    tree = scan(tmp_path, files)
    warns = delta_warnings(tree)
    assert len(warns) == 3 and all("name is not a pair of checksums" in w for w in warns)
    assert not [n for n in tree.nodes if n.path.endswith("-static-deltas.json")]


def test_a_directory_scan_names_the_deltas_too(tmp_path):
    d = tmp_path / "srv"
    for k, v in load().items():
        p = d / k
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(v)
    tree = Extractor(tmp_path / "w", isolate=False).scan_dir(d)
    assert len([w for w in tree.nodes[0].meta.get("warnings", []) if "static delta" in w]) == 2
