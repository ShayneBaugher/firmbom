"""CHM (ITSF) files. The fixture was written by Free Pascal's ``chmcmd`` 3.2.2 and read by chmlib's ``extract_chmLib`` and by
7-Zip (tests/fixtures/cod11/README.md); the expected SHA-256 values are those of the files the project listed."""

from __future__ import annotations

import hashlib
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.codecs import CodecError, lzx_chm
from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "cod11" / "chm"
SHA = {line.split()[1]: line.split()[0] for line in (FIX / "sha256.txt").read_text().splitlines()}
CHM = (FIX / "small.chm").read_bytes()


def _scan(tmp_path, data: bytes, name="help.chm"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / name
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    files = {n.path.split("/", 1)[1]: n.sha256 for n in tree.nodes[1:] if n.kind == "file"}
    warns = [w for n in tree.nodes for w in n.meta.get("warnings", ())]
    return tree, files, warns


def test_every_file_is_opened_with_the_listed_hash(tmp_path):
    tree, files, warns = _scan(tmp_path, CHM)
    assert tree.nodes[0].fmt == "chm" and not warns
    assert tree.nodes[0].meta["format_info"]["chm"]["compressed"] is True
    for name, sha in SHA.items():
        assert files.get(name) == sha, name
    assert {"#SYSTEM", "#STRINGS", "$OBJINST"} <= set(files)  # the system's own files are members too
    assert not any(n.startswith("::") for n in files)


def test_the_stream_spans_several_reset_segments():
    from firmbom.extract.handlers import cod11_chm as C
    import io
    f = io.BytesIO(CHM)
    hd = C._Header(f, 0, len(CHM))
    ents, why = C._entries(f, 0, hd, None)
    by = {n: (s, o, ln) for n, s, o, ln in ents}
    window_bits, reset_frames = C.Chm._control(C.Chm._read_meta(f, 0, hd, by[C.CONTROL]))
    blocks, size = C.Chm._reset_table(C.Chm._read_meta(f, 0, hd, by[C.RESET]), by[C.CONTENT][2])
    assert why is None and window_bits == 16 and reset_frames == 2 and size > 4 * 32768 and len(blocks) > 5


def test_truncated_file_is_not_opened_as_complete(tmp_path):
    tree, files, warns = _scan(tmp_path, CHM[:30000])
    assert SHA["big.txt"] != files.get("big.txt")


def test_damage_in_the_lzx_stream_ends_without_hanging_and_is_mostly_reported(tmp_path):
    # CHM has no checksum: damage is caught by the exact-length and exact-segment-use checks, which most flips trip
    # (a flipped literal bit can survive them; that is the format's weakness, not a decoder one)
    rnd = random.Random(3)
    reported = 0
    for i in range(6):
        data = bytearray(CHM)
        for _ in range(3):
            data[rnd.randrange(0x2000, len(data))] ^= 1 << rnd.randrange(8)
        _, files, warns = _scan(tmp_path / str(i), bytes(data))
        reported += any("compressed section is not decoded" in w for w in warns)
        assert "#SYSTEM" in files
    assert reported >= 3


def test_random_bytes_with_the_magic_are_not_chm(tmp_path):
    rnd = random.Random(8)
    for i in range(6):
        data = b"ITSF" + bytes(rnd.getrandbits(8) for _ in range(5000))
        tree, files, _ = _scan(tmp_path / str(i), data, "x.bin")
        assert tree.nodes[0].fmt != "chm" and not files


def test_codec_refuses_inconsistent_input():
    with pytest.raises(CodecError):
        lzx_chm.decompress(lambda k: b"\x00" * 64, 16, 40000, 2)  # no valid block header
    with pytest.raises(CodecError):
        lzx_chm.decompress(lambda k: b"", 16, 40000, 2)
    with pytest.raises(CodecError):
        lzx_chm.decompress(lambda k: b"", 12, 40000, 2)  # window not supported
    with pytest.raises(CodecError):
        lzx_chm.decompress(lambda k: b"", 16, 40000, 0)


def test_codec_check_can_stop_the_decode():
    class Stop(Exception):
        pass

    def check():
        raise Stop

    with pytest.raises(Stop):
        lzx_chm.decompress(lambda k: b"\x00" * 64, 16, 40000, 2, check)


def test_an_unknown_reset_table_version_is_reported_and_stored_files_still_open(tmp_path):
    from firmbom.extract.handlers import cod11_chm as C
    import io
    f = io.BytesIO(CHM)
    hd = C._Header(f, 0, len(CHM))
    by = {n: (s, o, ln) for n, s, o, ln in C._entries(f, 0, hd, None)[0]}
    at = hd.content + by[C.RESET][1]
    data = bytearray(CHM)
    data[at:at + 4] = struct.pack("<I", 7)
    _, files, warns = _scan(tmp_path, bytes(data))
    assert any("not decoded" in w for w in warns)
    assert "#SYSTEM" in files and "big.txt" not in files
