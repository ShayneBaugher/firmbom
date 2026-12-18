"""Round 13, lane u13/real: Qualcomm split images (``.mdt`` + ``.bNN``) joined by ``real13_mdtset.join_entries``.

The split sets are cut from the real firmware images of ``fixtures/soc/qcom`` the way the vendor's splitter does (``.mdt``
= ELF header segment + hash segment, ``.bNN`` = program segment NN), then joined and read by the ``qcom-mbn-elf`` handler,
which compares every segment with the hash table. A real set (OpenWrt 25.12.6 ipq807x ``q6_fw.mdt`` + ``q6_fw.b02``
... ``b08``, 5 MB) was checked the same way by hand; see ``docs/lanes/real13.md``.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, Entry
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import real13_mdtset as m

FIX = Path(__file__).parent / "fixtures" / "soc" / "qcom"


def _phdrs(d: bytes):
    off, = struct.unpack_from("<I", d, 28)
    n, = struct.unpack_from("<H", d, 44)
    return [struct.unpack_from("<8I", d, off + 32 * i) for i in range(n)]  # type off va pa filesz memsz flags align


def _split(d: bytes) -> dict[str, bytes]:
    ph = _phdrs(d)
    hi = next(i for i, p in enumerate(ph) if (p[6] >> 24) & 7 == 2)
    files = {"fw.mdt": d[:ph[0][4]] + d[ph[hi][1]:ph[hi][1] + ph[hi][4]]}
    for i, p in enumerate(ph):
        if i not in (0, hi) and p[4]:
            files[f"fw.b{i:02d}"] = d[p[1]:p[1] + p[4]]
    return files


def _entries(store: BlobStore, files: dict[str, bytes]) -> list[Entry]:
    out = []
    for name, data in files.items():
        sha, size = store.put_bytes(data)
        out.append(Entry(f"lib/fw/{name}", "file", sha256=sha, size=size))
    return out


def _join(tmp_path: Path, files: dict[str, bytes]):
    store = BlobStore(tmp_path / "store")
    ents = _entries(store, files)
    new, warns = m.join_entries(ents, store.path, store, 1 << 30)
    return store, new, warns


@pytest.mark.parametrize("name", ["v3_zap.mbn", "v6_zap.mbn", "v7_zap.mbn"])
def test_a_real_image_cut_into_parts_joins_and_every_hash_verifies(tmp_path, name):
    orig = (FIX / name).read_bytes()
    files = _split(orig)
    if len(files) < 2:
        pytest.skip("no program segment")
    store, new, warns = _join(tmp_path, files)
    assert not warns and [e.rel for e in new] == ["lib/fw/fw.mbn"]
    assert new[0].meta["split_kind"] == "qcom-mdt" and len(new[0].meta["joined_from"]) == len(files)
    joined = store.path(new[0].sha256).read_bytes()
    for p in _phdrs(orig)[1:]:
        assert joined[p[1]:p[1] + p[4]] == orig[p[1]:p[1] + p[4]]  # every segment at its own offset
    img = tmp_path / "joined.mbn"
    img.write_bytes(joined)
    tree = Extractor(tmp_path / "w").scan(img)
    info = tree.nodes[0].meta["format_info"]
    assert info["qcom_hash_check"] == "verified", info


def test_a_missing_or_wrong_sized_segment_file_is_not_joined(tmp_path):
    files = _split((FIX / "v3_zap.mbn").read_bytes())
    seg = next(k for k in files if k.endswith(tuple(f".b{i:02d}" for i in range(2, 20))))
    _s, new, warns = _join(tmp_path / "a", {k: v for k, v in files.items() if k != seg})
    assert not new and any("missing" in w for w in warns)
    _s, new, warns = _join(tmp_path / "b", {**files, seg: files[seg] + b"\0"})
    assert not new and any("program header says" in w for w in warns)


def test_other_files_are_left_alone(tmp_path):
    files = {"x.mdt": b"\x7fELF" + bytes(100), "x.b01": bytes(50), "y.b00": bytes(80), "note.txt": b"hi" * 40}
    _s, new, warns = _join(tmp_path, files)
    assert not new and not warns
    _s, new, warns = _join(tmp_path / "n", {})
    assert not new and not warns


def test_name_taken_and_hostile_mdt(tmp_path):
    files = _split((FIX / "v3_zap.mbn").read_bytes())
    store = BlobStore(tmp_path / "s")
    ents = _entries(store, files) + [Entry("lib/fw/fw.mbn", "file", sha256="0" * 64, size=3)]
    new, warns = m.join_entries(ents, store.path, store, 1 << 30)
    assert not new and any("name taken" in w for w in warns)
    d = bytearray(files["fw.mdt"])
    for i in range(0, len(d), 7):
        x = bytearray(d)
        x[i] ^= 0xFF
        ents = _entries(store, {**files, "fw.mdt": bytes(x)})
        m.join_entries(ents, store.path, store, 1 << 30)  # never raises
