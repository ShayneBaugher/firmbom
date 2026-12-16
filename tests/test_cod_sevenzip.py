"""7z coder chains: a first coder that is not LZMA followed by filters, two LZMA2 coders in series, and the 7-Zip-zstd
Zstandard coder. Samples are from the libarchive test suite (see fixtures/cod/README.md); the expected hashes come from
7-Zip 23.01 (`7z x`) and, for the Zstandard coder, bsdtar."""

from __future__ import annotations

from test_cod_support import FIX, scan_bytes, shas

CASES = {
    "chained_lzma2": {"5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"},
    "zstd": {"78c4e21e16557ab594f826fe2911f89ec3087c740d4bcf764a109fa82f6ed678", "7b31bcdcae082acfb825a0ad6fb2ec89bb513e929d2141b0ca4cc76507d72d5c",
             "afa58556544ba9ae93a29f01ed195792bb7de81a01f0fe5ec16b5080026d01c6", "c9f108c61708205bf1c78db452afa20db16bea6957cdc4b51505af2174c17c03"},
    "zstd_bcj": {"262896c22f639d25d654152b1d8391417a317a438f514210f436b1ee9b1a0a6f"},
    "ppmd_arm64": {"dbbda8fcf7daf3ee8d30417b368cf6ceacdb10773207bb4674d5b1d64fd00066"},
    "deflate_delta": {"129b3cb031885bce9928abf287aaf615084a88f24b1e2e7cd1e1e799c0059e72"},
    "bcj_bzip2": {"9f24006793ce80bfb91dd66d8f65a3241cfc2c24155ec9073856cd450ae46088"},
}


def test_chains_match_the_reference_tools(tmp_path):
    for name, want in CASES.items():
        sub = tmp_path / name
        sub.mkdir()
        got = shas(scan_bytes(sub, f"{name}.7z", (FIX / "lib" / f"7zip_{name}.7z").read_bytes()))
        assert want <= got, name


def test_truncated_chain_is_not_emitted_as_data(tmp_path):
    raw = (FIX / "lib" / "7zip_bcj_bzip2.7z").read_bytes()
    cut = raw[: len(raw) // 2]
    tree = scan_bytes(tmp_path, "cut.7z", cut)
    assert not (CASES["bcj_bzip2"] & shas(tree))


def test_zstd_coder_with_damaged_frame_is_not_emitted(tmp_path):
    raw = bytearray((FIX / "lib" / "7zip_zstd.7z").read_bytes())
    raw[40] ^= 0xFF
    tree = scan_bytes(tmp_path, "bad.7z", bytes(raw))
    assert not (CASES["zstd"] <= shas(tree))


def test_riscv_filter_matches_the_crc_stored_in_the_archive(tmp_path):
    import zlib

    for name in ("lzma1", "lzma2", "deflate"):
        sub = tmp_path / name
        sub.mkdir()
        tree = scan_bytes(sub, f"{name}.7z", (FIX / "lib" / f"7zip_riscv_{name}.7z").read_bytes())
        crcs = {zlib.crc32(tree.store.path(n.sha256).read_bytes()) for n in tree.nodes if n.sha256 and n.size == 8488}
        assert 0xF7ED24E7 in crcs, name


def test_riscv_filter_pieces_equal_the_whole_stream():
    from firmbom.extract.handlers.cod_filters import Riscv

    # instructions at every alignment: JAL (ra), AUIPC pairs in both forms, and noise
    data = bytes([0xEF, 0x00, 0x40, 0x10, 0x97, 0x05, 0x00, 0x00, 0x83, 0xA5, 0x05, 0x01, 0x17, 0x01, 0x00, 0x00]) * 40
    data += bytes(range(256)) * 3
    whole = Riscv().run(data, True)
    f = Riscv()
    parts = b"".join(f.run(data[i:i + 7], False) for i in range(0, len(data), 7)) + f.run(b"", True)
    assert parts == whole and len(whole) == len(data)
