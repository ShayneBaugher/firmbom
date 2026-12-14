"""UPX unpacking: the NRV2B/D/E decoders (against a test encoder), UPX's call filters, a packed ELF rebuilt
byte for byte, and hostile inputs."""

from __future__ import annotations

import random
import struct
import zlib

import pytest

from firmbom.extract import upxlib as U
from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.upx import UpxPacked

from nrv2b_encoder import nrv2b_compress
from upx_build import ctok_filter, make_elf32, nrv_compress, pack_elf32

METHODS = {  # UPX method id -> (kind, word bytes)
    2: ("b", 4), 3: ("b", 1), 4: ("b", 2), 5: ("d", 4), 6: ("d", 1), 7: ("d", 2), 8: ("e", 4), 9: ("e", 1),
    10: ("e", 2),
}


def sample(n: int, seed: int = 1) -> bytes:
    rng = random.Random(seed)
    words = [bytes(rng.randrange(256) for _ in range(rng.randrange(2, 9))) for _ in range(40)]
    out = bytearray()
    while len(out) < n:
        r = rng.random()
        if r < 0.5:
            out += rng.choice(words)
        elif r < 0.7 and len(out) > 300:
            s = rng.randrange(0, len(out) - 100)
            out += out[s:s + rng.randrange(3, 90)]
        elif r < 0.75 and len(out) > 5000:
            s = rng.randrange(0, len(out) - 300)  # far match: offsets beyond the 0x500/0xd00 length bumps
            out += out[s:s + rng.randrange(3, 40)]
        elif r < 0.8:
            out += bytes([rng.randrange(256)]) * rng.randrange(3, 300)
        else:
            out += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 8)))
    return bytes(out[:n])


@pytest.mark.parametrize("method", sorted(METHODS))
def test_nrv_roundtrip(method):
    kind, wb = METHODS[method]
    for n, seed in ((1, 1), (7, 2), (3000, 3), (20000, 4)):
        data = sample(n, seed)
        packed = nrv_compress(kind, data, wb)
        assert U.nrv_decompress(method, packed, len(data)) == data


def test_nrv2b_matches_independent_encoder():
    data = sample(12000, 9)
    assert U.nrv_decompress(U.M_NRV2B_8, nrv2b_compress(data), len(data)) == data


def test_nrv_wrong_size_and_truncation_are_errors():
    data = sample(4000, 5)
    packed = nrv_compress("e", data, 4)
    with pytest.raises(U.UpxError):
        U.nrv_decompress(U.M_NRV2E_LE32, packed, len(data) + 1)
    with pytest.raises(U.UpxError):
        U.nrv_decompress(U.M_NRV2E_LE32, packed, len(data) - 1)
    for cut in (0, 1, 5, len(packed) // 2, len(packed) - 3):
        with pytest.raises(U.UpxError):
            U.nrv_decompress(U.M_NRV2E_LE32, packed[:cut], len(data))


@pytest.mark.parametrize("method", sorted(METHODS))
def test_nrv_garbage_terminates(method):
    rng = random.Random(method)
    for blob in (bytes(4096), b"\xff" * 4096, bytes(rng.randrange(256) for _ in range(4096))):
        try:
            U.nrv_decompress(method, blob, 1 << 16)
        except U.UpxError:
            pass


def test_ctok_filter_roundtrip():
    rng = random.Random(3)
    code = bytearray(rng.randrange(256) for _ in range(4000))
    for i in range(50, 3900, 37):  # calls to targets inside the buffer
        tgt = rng.randrange(0, 4000)
        code[i] = 0xE8
        code[i + 1:i + 5] = ((tgt - i - 5) & 0xFFFFFFFF).to_bytes(4, "little")
    orig = bytes(code)
    # a cto that no out-of-buffer call operand starts with: pick one by trial
    for cto in range(1, 255):
        buf = bytearray(orig)
        if ctok_filter(buf, cto):
            break
    assert bytes(buf) != orig
    U.unfilter(0x46, buf, cto)
    assert bytes(buf) == orig


def test_unfilter_unknown_id_is_unsupported():
    with pytest.raises(U.UpxUnsupported):
        U.unfilter(0x77, bytearray(64), 0)


def _orig():
    text = b"\x55\x89\xe5" + sample(6000, 11) + b"banner: example-lib 1.2.3 \x00"
    return make_elf32(text, b"data-section " + sample(900, 12), tail=b"shstrtab\x00.text\x00", gap=60)


@pytest.mark.parametrize("method", [2, 3, 5, 6, 8, 9, 4, 14])
@pytest.mark.parametrize("stub_first", [False, True])
def test_unpack_elf32_exact(method, stub_first):
    orig = _orig()
    packed = pack_elf32(orig, method=method, stub_first=stub_first)
    ph = U.find_packheader(packed, len(packed), len(packed) - 300)
    assert ph is not None and ph.u_file_size == len(orig)
    res = U.unpack_elf(packed, ph, 1 << 26)
    assert res.data == orig and res.checksum_ok


def test_unpack_elf32_with_call_filter():
    orig = _orig()
    packed = pack_elf32(orig, method=8, filter_id=0x46, filter_cto=0x77)
    ph = U.find_packheader(packed, len(packed), len(packed) - 300)
    res = U.unpack_elf(packed, ph, 1 << 26)
    assert res.data == orig and res.checksum_ok and 0x46 in res.filters


def test_bad_checksum_is_reported_not_trusted():
    packed = pack_elf32(_orig(), method=2, bad_adler=True)
    ph = U.find_packheader(packed, len(packed), len(packed) - 300)
    assert not U.unpack_elf(packed, ph, 1 << 26).checksum_ok


def _ctx(tmp_path):
    return ExtractContext(BlobStore(tmp_path / "blobs"), Limits(), tmp_path)


def _run(tmp_path, data: bytes):
    p = tmp_path / "prog"
    p.write_bytes(data)
    h = UpxPacked()
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(data))
    assert m is not None
    m.info["src_name"] = "prog"
    ctx = _ctx(tmp_path)
    h.extract(p, 0, m.length, ctx, m)
    return ctx


def test_handler_emits_the_original(tmp_path):
    orig = _orig()
    ctx = _run(tmp_path, pack_elf32(orig, method=8))
    assert ctx.meta["upx"]["unpacked"] is True and ctx.meta["upx"]["checksums_verified"]
    e = ctx.entries["prog"]
    assert e.kind == "file" and e.size == len(orig)
    assert (tmp_path / "blobs").exists()
    import hashlib
    assert e.sha256 == hashlib.sha256(orig).hexdigest()


def test_handler_reports_what_it_cannot_unpack(tmp_path):
    packed = bytearray(pack_elf32(_orig(), method=2))
    # damage a compressed block: the sums no longer match -> reported, no child
    packed[200] ^= 0xFF
    ph = U.find_packheader(bytes(packed), len(packed), len(packed) - 300)
    assert ph is not None
    ctx = _run(tmp_path, bytes(packed))
    assert ctx.meta["upx"]["unpacked"] is False
    assert any("not unpacked" in w for w in ctx.warnings)
    assert ctx.entries["upx-packed"].kind == "other"


def test_handler_unsupported_filter_is_reported(tmp_path):
    packed = bytearray(pack_elf32(_orig(), method=2, filter_id=0x46, filter_cto=0x77))
    # rewrite every block's filter id to one that is not implemented
    pos = 52 + 64 + 12 + 12
    while True:
        su, sc = struct.unpack_from("<II", packed, pos)
        if su == 0:
            break
        if packed[pos + 9]:
            packed[pos + 9] = 0x87
        pos += 12 + sc
    ctx = _run(tmp_path, bytes(packed))
    assert ctx.meta["upx"]["unpacked"] is False
    assert "filter 0x87" in ctx.meta["upx"]["not_unpacked_because"]


def test_hostile_truncations_and_flips_never_crash(tmp_path):
    packed = pack_elf32(_orig(), method=5)
    rng = random.Random(7)
    cuts = sorted(rng.sample(range(0, len(packed)), 25))
    for cut in cuts:
        data = packed[:cut]
        ph = U.find_packheader(data, len(data), max(0, len(data) - 300), False)
        if ph is None:
            continue
        try:
            U.unpack_elf(data, ph, 1 << 26)
        except U.UpxError:
            pass
    for _ in range(60):
        b = bytearray(packed)
        for _k in range(rng.randrange(1, 4)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        ph = U.find_packheader(bytes(b), len(b), max(0, len(b) - 300), False)
        if ph is None:
            continue
        try:
            U.unpack_elf(bytes(b), ph, 1 << 26)
        except U.UpxError:
            pass


def test_oversized_original_is_refused(tmp_path):
    packed = bytearray(pack_elf32(_orig(), method=2))
    off = struct.unpack_from("<I", packed, len(packed) - 4)[0]
    struct.pack_into("<I", packed, off + 4, 0x7FFFFF00)  # p_filesize
    ph = U.find_packheader(bytes(packed), len(packed), len(packed) - 300)
    with pytest.raises(U.UpxError):
        U.unpack_elf(bytes(packed), ph, 1 << 30)


def test_packed_shared_object_is_unsupported():
    packed = bytearray(pack_elf32(_orig(), method=2))
    struct.pack_into("<I", packed, 52, 2)  # first program header becomes PT_DYNAMIC
    ph = U.find_packheader(bytes(packed), len(packed), len(packed) - 300)
    with pytest.raises(U.UpxUnsupported):
        U.unpack_elf(bytes(packed), ph, 1 << 26)


def test_scan_unpacks_and_drops_the_packed_count(tmp_path):
    orig = _orig()
    exe = tmp_path / "tool"
    exe.write_bytes(pack_elf32(orig, method=3))
    tree = Extractor(tmp_path / "w").scan(exe)
    kids = [n for n in tree.nodes if n.path == "tool/tool"]
    assert kids and kids[0].size == len(orig)
    parent = [n for n in tree.nodes if n.path == "tool"][0]
    assert parent.meta["format_info"]["upx"]["unpacked"] is True
    assert parent.meta.get("appended_archive") == "upx"
    assert not parent.extracted  # it stays a leaf: the packed file is what ships
    # the packed-executable detector skips a file that was unpacked
    from firmbom.analyze.detectors.packers import detect_packers

    class _V:
        def leaf_files(self_inner):
            yield parent

        def read(self_inner, node, n):
            return exe.read_bytes()[:n]

    class _F:
        packed: list = []

    f = _F()
    f.packed = []
    parent.fmt = "elf"
    detect_packers(_V(), f)
    assert f.packed == []
    parent.meta["format_info"]["upx"]["unpacked"] = False
    detect_packers(_V(), f)
    assert [p["path"] for p in f.packed] == ["tool"]
