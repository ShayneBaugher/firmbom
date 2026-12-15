"""Split and multi-part archives (numbered parts, split(1) suffixes, spanned zip)."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, Entry, Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import arc_split as sp

FIX = Path(__file__).parent / "fixtures" / "arc" / "split"
SMALL = {"acme.bin": "9e9d246c6f2055c51937a541459f32e97a3b9048b1c6794529e0b7865cf77fcf",
         "lib.so": "72df8b7f40eadda5a7e7a68846051b03d5934d684cbfe81bffd22766db6c1f64",
         "readme.txt": "edcf1fc6aa5fb3e95ff5501905c9dbd0c10da58d711c98936131666557590998"}
BIG = {"acme.bin": "8d5bdf9d7757b8b7f3effc6597510c6140e900b906ee48a7d014c3d057c5c34d",
       "lib.so": "5df5a8d361e5e7a56af159fbbcd1c8d86068b4ef22c2c1007df008fa3bf649b8",
       "readme.txt": SMALL["readme.txt"]}


def hashes(tree) -> dict[str, str]:
    return {n.path.rsplit("/", 1)[-1]: n.sha256 for n in tree.nodes if n.kind == "file" and n.sha256}


def stage(tmp: Path, *names: str) -> Path:
    d = tmp / "in"
    d.mkdir()
    for n in names:
        shutil.copy(FIX / n, d / n)
    return d


SETS = {"acme.7z.001": ["acme.7z.001", "acme.7z.002", "acme.7z.003"],
        "acme.tar.gz.part-aa": ["acme.tar.gz.part-aa", "acme.tar.gz.part-ab", "acme.tar.gz.part-ac"],
        "acme.zip.001": ["acme.zip.001", "acme.zip.002", "acme.zip.003"],
        "acme-split.z01": ["acme-split.z01", "acme-split.zip"]}


@pytest.mark.parametrize("first,want", [("acme.7z.001", SMALL), ("acme.tar.gz.part-aa", SMALL),
                                        ("acme.zip.001", SMALL), ("acme-split.z01", BIG)])
def test_scan_first_part_from_disk(tmp_path, first, want):
    d = stage(tmp_path, *SETS[first])
    tree = Extractor(tmp_path / "w").scan(d / first)
    got = hashes(tree)
    for name, sha in want.items():
        assert got.get(name) == sha, (name, sorted(got))


def test_find_sets_conventions():
    sets = {s.joined: s for s in sp.find_sets(
        ["a.7z.001", "a.7z.002", "b.tar.gz.part-aa", "b.tar.gz.part-ab", "c.z01", "c.z02", "c.zip", "d.zip",
         "libfoo.so.1", "e.img.aa", "e.img.ab", "f.bin.001"])}
    assert sets["a.7z"].ok and sets["a.7z"].parts == ["a.7z.001", "a.7z.002"]
    assert sets["b.tar.gz"].ok
    assert sets["c.joined.zip"].parts == ["c.z01", "c.z02", "c.zip"]
    assert sets["e.img"].ok
    assert "d.zip" not in sets and "libfoo.so" not in sets and "f.bin" not in sets  # one part is not a set


def test_gap_is_reported_not_joined():
    (s,) = sp.find_sets(["a.7z.001", "a.7z.003"])
    assert not s.ok and "missing part 2" in s.problems


def test_set_not_starting_at_first_part():
    (s,) = sp.find_sets(["a.7z.002", "a.7z.003"])
    assert not s.ok


def entries_of(names: list[str], store: BlobStore) -> tuple[list[Entry], dict[str, Path]]:
    out = []
    paths = {}
    for n in names:
        sha, size = store.put_region(FIX / n, 0, None)
        out.append(Entry(f"rel/{n}", "file", sha256=sha, size=size))
        paths[sha] = store.path(sha)
    return out, paths


def test_join_entries_hook(tmp_path):
    store = BlobStore(tmp_path / "blobs")
    ents, _ = entries_of(["acme.7z.001", "acme.7z.002", "acme.7z.003"], store)
    new, warns = sp.join_entries(ents, store.path, store)
    assert not warns and [e.rel for e in new] == ["rel/acme.7z"]
    joined = store.path(new[0].sha256).read_bytes()
    assert joined == b"".join((FIX / f"acme.7z.00{i}").read_bytes() for i in (1, 2, 3))
    assert new[0].meta["joined_from"] == ["rel/acme.7z.001", "rel/acme.7z.002", "rel/acme.7z.003"]


def test_join_entries_missing_part_warns(tmp_path):
    store = BlobStore(tmp_path / "blobs")
    ents, _ = entries_of(["acme.7z.001", "acme.7z.003"], store)
    new, warns = sp.join_entries(ents, store.path, store)
    assert not new and "missing part 2" in warns[0]


class _JoiningExtractor(Extractor):
    """The engine hook as the coordinator will wire it: join parts once a container's members are attached."""

    def _attach(self, node, entries, is_fs, queue, depth):
        new, _ = sp.join_entries(entries, self.tree.blob_path, self.store)
        super()._attach(node, entries + new, is_fs, queue, depth)

    def blob(self, sha):  # pragma: no cover
        return self.store.path(sha)


def test_directory_scan_with_hook_opens_split_zip(tmp_path):
    d = stage(tmp_path, "acme-split.z01", "acme-split.zip")
    tree = _JoiningExtractor(tmp_path / "w").scan_dir(d)
    got = hashes(tree)
    for name, sha in BIG.items():
        assert got.get(name) == sha, (name, sorted(got))


def test_directory_scan_with_hook_opens_numbered_7z(tmp_path):
    d = stage(tmp_path, "acme.7z.001", "acme.7z.002", "acme.7z.003")
    tree = _JoiningExtractor(tmp_path / "w").scan_dir(d)
    got = hashes(tree)
    for name, sha in SMALL.items():
        assert got.get(name) == sha, (name, sorted(got))


def test_spanned_zip_rewrite_matches_zipfile(tmp_path):
    import zipfile
    out = tmp_path / "j.zip"
    sp.join_parts("zip", [FIX / "acme-split.z01", FIX / "acme-split.zip"], out)
    with zipfile.ZipFile(out) as z:
        assert z.testzip() is None
        for n, sha in BIG.items():
            assert hashlib.sha256(z.read(n)).hexdigest() == sha


def test_spanned_zip_wrong_part_count_refused(tmp_path):
    out = tmp_path / "j.zip"
    with pytest.raises(sp.JoinError):
        sp.join_parts("zip", [FIX / "acme-split.zip"], out)


def test_spanned_zip_truncated_last_part_refused(tmp_path):
    cut = tmp_path / "x.zip"
    cut.write_bytes((FIX / "acme-split.zip").read_bytes()[:-30])
    with pytest.raises(sp.JoinError):
        sp.join_parts("zip", [FIX / "acme-split.z01", cut], tmp_path / "j.zip")


def test_hostile_central_directory_offsets(tmp_path):
    data = bytearray((FIX / "acme-split.zip").read_bytes())
    i = data.rfind(b"PK\x01\x02")
    data[i + 34:i + 36] = b"\x09\x00"  # an entry on disk 9 of a two-part set
    bad = tmp_path / "x.zip"
    bad.write_bytes(bytes(data))
    with pytest.raises(sp.JoinError):
        sp.join_parts("zip", [FIX / "acme-split.z01", bad], tmp_path / "j.zip")


def test_random_blob_named_like_a_part_is_not_a_match(tmp_path):
    d = tmp_path / "in"
    d.mkdir()
    (d / "x.bin.001").write_bytes(bytes(range(256)) * 40)
    (d / "x.bin.002").write_bytes(bytes(range(256)) * 40)
    h = sp.ArcSplit()
    with open(d / "x.bin.001", "rb") as f:
        assert h.probe(f, 0, 10240) is None


def test_part_size_budget(tmp_path):
    with pytest.raises(sp.JoinError):
        sp.join_parts("numeric", [FIX / "acme.7z.001", FIX / "acme.7z.002"], tmp_path / "j", max_bytes=100)


def test_limits_default_unchanged():
    assert Limits().max_file_bytes > 0
