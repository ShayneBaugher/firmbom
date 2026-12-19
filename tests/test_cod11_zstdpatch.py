"""zstd ``--patch-from`` frames. Fixtures were written by the zstd 1.5.5 CLI and checked with its own ``zstd -d
--patch-from`` (tests/fixtures/cod11/README.md); the expected SHA-256 is that of the file the CLI compressed."""

from __future__ import annotations

import io
import os
import random
import shutil
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, Entry
from firmbom.extract.codecs import CodecError, zstd_patch
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import cod11_zstdpatch
from firmbom.extract.handlers.cod_frames import Zstd

FIX = Path(__file__).parent / "fixtures" / "cod11" / "zstd_patch"
NEW = "761aedade1eba627ac3bd2670150ce4ec4b56a484284a478ab9fef90e0e8b136"
SIZE = 143758
OPENED = ("default", "long27", "wlog18", "nocs")


def _scan(tmp_path, name, ref=True, ref_bytes=None, patch=None):
    d = tmp_path / "in"
    d.mkdir(parents=True, exist_ok=True)
    p = d / (name + ".zst")
    p.write_bytes((FIX / (name + ".zst")).read_bytes() if patch is None else patch)
    if ref_bytes is not None:
        (d / "ref.bin").write_bytes(ref_bytes)
    elif ref:
        shutil.copy(FIX / "ref.bin", d / "ref.bin")
    tree = Extractor(tmp_path / "w").scan(p)
    kids = [n for n in tree.nodes[1:]]
    return tree, kids


def _warnings(tree):
    return [w for n in tree.nodes for w in n.meta.get("warnings", ())]


@pytest.mark.parametrize("name", OPENED)
def test_opened_against_the_file_beside_it(tmp_path, name):
    tree, kids = _scan(tmp_path, name)
    assert tree.nodes[0].fmt == "zstd"
    assert [k.sha256 for k in kids if k.kind == "file"][:1] == [NEW]
    assert not _warnings(tree)


@pytest.mark.parametrize("name", OPENED)
def test_named_when_no_reference_is_beside_it(tmp_path, name):
    tree, kids = _scan(tmp_path, name, ref=False)
    assert tree.nodes[0].fmt == "zstd"
    assert not any(k.kind == "file" for k in kids)
    assert any("needs reference data" in w and "zstd --patch-from" in w for w in _warnings(tree))
    assert any(k.kind == "other" for k in kids)


def test_named_facts_state_window_and_checksum(tmp_path):
    tree, _ = _scan(tmp_path, "default", ref=False)
    w = " ".join(_warnings(tree))
    assert f"window {SIZE} bytes" in w and f"{SIZE} bytes of content" in w and "content checksum" in w
    info = tree.nodes[0].meta["format_info"]
    assert info["zstd_needs"] == "reference data" and info["zstd_window"] == SIZE


def test_without_checksum_a_candidate_is_never_trusted(tmp_path):
    tree, kids = _scan(tmp_path, "nocheck")
    assert not any(k.kind == "file" for k in kids)
    assert any("no content checksum" in w for w in _warnings(tree))


def test_wrong_reference_is_refused(tmp_path):
    ref = bytearray((FIX / "ref.bin").read_bytes())
    ref[70000] ^= 0x55
    tree, kids = _scan(tmp_path, "default", ref_bytes=bytes(ref))
    assert not any(k.kind == "file" for k in kids)
    assert any("no file beside the input is its reference" in w for w in _warnings(tree))


def test_right_reference_found_among_other_files(tmp_path):
    d = tmp_path / "in"
    d.mkdir()
    rnd = random.Random(1)
    for i in range(5):
        (d / f"other{i}.bin").write_bytes(bytes(rnd.getrandbits(8) for _ in range(5000)))
    shutil.copy(FIX / "ref.bin", d / "zz-reference.bin")
    p = d / "default.zst"
    shutil.copy(FIX / "default.zst", p)
    tree = Extractor(tmp_path / "w").scan(p)
    assert NEW in {n.sha256 for n in tree.nodes}


def test_damaged_frame_is_not_called_a_patch_frame(tmp_path):
    data = bytearray((FIX / "default.zst").read_bytes())
    for pos in (40, 100, 200):
        data[pos] ^= 0xFF
    tree, kids = _scan(tmp_path, "default", patch=bytes(data))
    assert not any("needs reference data" in w for w in _warnings(tree))
    assert not any(k.kind == "file" and k.sha256 == NEW for k in kids)


def _frame_with_block(body: bytes, checksum: bool = True) -> bytes:
    """A frame whose structure is valid (header, one compressed block of random bytes, checksum field)."""
    hdr = b"\x28\xb5\x2f\xfd" + bytes([0xA4 if checksum else 0xA0]) + len(body).to_bytes(4, "little")
    bh = (1 | 2 << 1 | len(body) << 3).to_bytes(3, "little")
    return hdr + bh + body + (b"\0\0\0\0" if checksum else b"")


def test_structurally_valid_frames_of_random_blocks_are_not_patch_frames():
    rnd = random.Random(5)
    for n in range(40):
        data = _frame_with_block(bytes(rnd.getrandbits(8) for _ in range(200 + n * 13)))
        m = Zstd().probe(io.BytesIO(data), 0, len(data))  # round 15: a complete checksummed frame may be a no-dictID frame\n        assert m is None or not m.info.get("needs_reference"), n


def test_truncated_frame_is_not_named(tmp_path):
    tree, _ = _scan(tmp_path, "default", patch=(FIX / "default.zst").read_bytes()[:300], ref=False)
    assert not any("needs reference data" in w for w in _warnings(tree))


def test_codec_checks_and_stops(tmp_path):
    frame = (FIX / "default.zst").read_bytes()
    ref = (FIX / "ref.bin").read_bytes()
    out = io.BytesIO()
    assert zstd_patch.decode_with_reference(lambda: io.BytesIO(frame), ref, SIZE, out, lambda: None, 1 << 30) == SIZE
    with pytest.raises(CodecError):
        zstd_patch.decode_with_reference(lambda: io.BytesIO(frame), ref, SIZE, io.BytesIO(), lambda: None, 1000)
    with pytest.raises(CodecError):
        zstd_patch.decode_with_reference(lambda: io.BytesIO(frame), bytes(len(ref)), SIZE, io.BytesIO(),
                                         lambda: None, 1 << 30)

    def stop():
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        zstd_patch.decode_with_reference(lambda: io.BytesIO(frame), ref, SIZE, io.BytesIO(), stop, 1 << 30)
    assert not zstd_patch.needs_reference(lambda: io.BytesIO(frame), 0, True)


# the member hook: references that are members of the same container


def _members(tmp_path, files: dict[str, bytes]):
    store = BlobStore(tmp_path / "bl")
    entries = []
    for rel, data in files.items():
        sha, size = store.put_stream(io.BytesIO(data))
        entries.append(Entry(rel, "file", sha256=sha, size=size))
    return store, entries


def test_member_patch_is_opened_against_a_sibling_member(tmp_path):
    store, entries = _members(tmp_path, {
        "ota/base.bin": (FIX / "ref.bin").read_bytes(), "ota/noise.bin": os.urandom(3000),
        "ota/new.bin.zst": (FIX / "default.zst").read_bytes(), "top.txt": b"x" * 20})
    new, warns = cod11_zstdpatch.join_entries(entries, lambda sha: store.path(sha), store, 1 << 30)
    assert [e.rel for e in new] == ["ota/new.bin"] and not warns
    assert new[0].sha256 == NEW and new[0].size == SIZE
    assert new[0].meta["zstd_patch_from"] == "ota/base.bin"


def test_member_patch_without_its_reference_adds_nothing(tmp_path):
    store, entries = _members(tmp_path, {"a/patch.zst": (FIX / "default.zst").read_bytes(), "a/noise": os.urandom(4000)})
    assert cod11_zstdpatch.join_entries(entries, lambda sha: store.path(sha), store, 1 << 30) == ([], [])


def test_member_reference_in_another_directory_is_not_used(tmp_path):
    store, entries = _members(tmp_path, {"a/patch.zst": (FIX / "default.zst").read_bytes(),
                                         "b/ref.bin": (FIX / "ref.bin").read_bytes()})
    assert cod11_zstdpatch.join_entries(entries, lambda sha: store.path(sha), store, 1 << 30) == ([], [])


def test_member_output_over_the_budget_adds_nothing(tmp_path):
    store, entries = _members(tmp_path, {"a/patch.zst": (FIX / "default.zst").read_bytes(),
                                         "a/ref.bin": (FIX / "ref.bin").read_bytes()})
    new, _ = cod11_zstdpatch.join_entries(entries, lambda sha: store.path(sha), store, 1000)
    assert new == []
