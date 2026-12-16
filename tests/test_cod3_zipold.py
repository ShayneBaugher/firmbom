"""Zip methods 1-6 (Shrink, Reduce, Implode): third-party samples and archives written by the fixture encoders."""

from __future__ import annotations

import random
import struct
import sys
import zipfile
from pathlib import Path

import pytest
from test_cod_support import root_warnings, scan_bytes, sha, shas

FIX = Path(__file__).parent / "fixtures" / "cod3"
ZO = FIX / "zipold"
sys.path.insert(0, str(FIX))
import make_zipold as MK  # noqa: E402

from firmbom.extract.handlers import cod3_zipold as Z  # noqa: E402
from firmbom.extract.handlers import cod_zipmethods as M  # noqa: E402

# sha256 of the members of the third-party samples (Apache commons-compress test resources), as written by Info-ZIP unzip
THIRD_PARTY = {
    "cc_SHRUNK.ZIP": {"1f155fbeed0dc3b21ee30e7a648c98ba1123083b814a58ad852d37447a608f0e",
                      "2402e6ef55b5f8886f6632078f50a23cbc73ece37aac7951e77c2a4098acdf5f"},
    "cc_imploding-4Kdict-2trees.zip": {"fdb715b10947e98f8bfb104194f9be0cda1b809391a8dc2100d78a25c06c7812"},
    "cc_imploding-8Kdict-3trees.zip": {"3ddf9be5c28fe27dad143a5dc76eea25222ad1dd68934a047064e56ed2fa40c5"},
    "cc_lorem-ipsum-implode.zip": {"a00c4f3f36515c96b2faef71c054e7f3e86a4f0f4ed4824cb7c5293bb455d28a"},
}
SAMPLES = {k: MK.sample(k) for k in ("small", "mixed", "text")}


def _kind(name: str) -> str:
    return "small" if "small" in name else ("text" if "text" in name else "mixed")


@pytest.mark.parametrize("name", sorted(THIRD_PARTY))
def test_third_party_samples_equal_infozip_output(tmp_path, name):
    tree = scan_bytes(tmp_path, name, (ZO / name).read_bytes())
    assert THIRD_PARTY[name] <= shas(tree)
    assert not [w for w in root_warnings(tree) if "unsupported" in w or "not decoded" in w]


@pytest.mark.parametrize("name", ["shrink.zip", "implode.zip", "reduce1.zip", "reduce2.zip", "reduce3.zip", "reduce4.zip"])
def test_written_archives_give_the_original_bytes(tmp_path, name):
    tree = scan_bytes(tmp_path, name, (ZO / name).read_bytes())
    want = {sha(SAMPLES[_kind(zi.filename)]) for zi in zipfile.ZipFile(ZO / name).infolist()}
    assert want <= shas(tree)
    assert not root_warnings(tree)


def test_shrink_fixture_uses_every_feature():
    """The large member must reach 13-bit codes and the partial clear (the encoder clears when the table is full)."""
    z = zipfile.ZipFile(ZO / "shrink.zip")
    zi = z.getinfo("shrink_text.bin")
    raw = M.raw_bytes(z.fp, zi)
    bits = Z._Bits(raw)
    seen: set[int] = set()
    size = 9
    try:
        while True:
            c = bits.read(size)
            if c == 256:
                ctl = bits.read(size)
                seen.add(ctl)
                size += ctl == 1
    except ValueError:
        pass
    assert seen == {1, 2} and size == 13


def test_each_method_is_dispatched_with_its_flags():
    z = zipfile.ZipFile(ZO / "implode.zip")
    assert sorted(zi.flag_bits & 6 for zi in z.infolist()) == [0, 2, 4, 6]
    for zi in z.infolist():
        assert M.member(z.fp, zi, 1 << 20) == SAMPLES["mixed"]


def test_wrong_implode_flags_do_not_produce_the_member():
    z = zipfile.ZipFile(ZO / "implode.zip")
    zi = z.getinfo("implode_4k_2trees.bin")
    raw = M.raw_bytes(z.fp, zi)
    with pytest.raises(ValueError):
        out = Z.explode(raw, zi.file_size, 6)  # 8K window + literal tree: the tree sizes do not fit
        assert out != SAMPLES["mixed"]
        raise ValueError("decoded to other data")


@pytest.mark.parametrize("name", ["shrink.zip", "implode.zip", "reduce2.zip"])
def test_truncated_and_flipped_members_never_escape(name):
    z = zipfile.ZipFile(ZO / name)
    rnd = random.Random(5)
    for zi in z.infolist():
        raw = M.raw_bytes(z.fp, zi)
        for _ in range(30):
            cut = raw[: rnd.randrange(0, len(raw))]
            bad = bytearray(raw)
            for _k in range(3):
                bad[rnd.randrange(len(bad))] ^= 1 << rnd.randrange(8)
            for blob in (cut, bytes(bad)):
                try:
                    out = M.decode(zi.compress_type, blob, zi.file_size, 1 << 24, zi.flag_bits)
                except M.MemberError:
                    continue
                assert len(out) == zi.file_size


@pytest.mark.parametrize("method,flags", [(1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (6, 0), (6, 2), (6, 4), (6, 6)])
def test_random_data_is_refused_or_bounded(method, flags):
    rnd = random.Random(method * 10 + flags)
    for n in (0, 1, 7, 300, 5000):
        blob = bytes(rnd.getrandbits(8) for _ in range(n))
        try:
            out = M.decode(method, blob, 1000, 1 << 20, flags)
            assert len(out) == 1000
        except M.MemberError:
            pass


def test_absurd_size_claims_are_refused_before_decoding():
    with pytest.raises(M.MemberError):
        M.decode(1, b"\x00" * 10, 1 << 40, 1 << 20)


def test_reduce_distance_before_start_is_an_error():
    # a follower table of zeros (256 x 6 bits), then 0x90 with a distance reaching before the output
    bw = MK.BitWriter()
    for _ in range(256):
        bw.put(0, 6)
    for b in (0x90, 0x01, 0x05):
        bw.put(b, 8)
    with pytest.raises(ValueError):
        Z.unreduce(bw.finish(), 10, 1)


def test_zip_with_a_directory_entry_and_shrink_member_is_listed_once(tmp_path):
    tree = scan_bytes(tmp_path, "s.zip", (ZO / "cc_SHRUNK.ZIP").read_bytes())
    names = sorted(n.path.split("/", 1)[1] for n in tree.nodes[1:] if n.kind == "file")
    assert names == ["TEST1.XML", "TEST2.XML"]
    assert struct.calcsize("<I") == 4
