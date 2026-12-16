# Fixtures of the `test_cod_*` tests

Every file is a compressed or archived form of the deterministic payload `payload()` in `tests/test_cod_support.py`
(or of a named part of it). The tests decode the file with firmbom and compare the SHA-256 of what comes out with the
payload's. Rebuild everything, from this directory, in a Linux shell with the tools below:

    python3 make.py            # all groups
    python3 make.py lzip       # one group

Reference tools (Ubuntu 24.04 archive): lzip/plzip 1.11, xz 5.4.5, zstd 1.5.5, lz4 1.9.4, lzop 1.04, bzip2 1.0.8,
bzip3 1.4.0, brotli 1.1.0, GNU tar 1.35, GNU cpio 2.15, Info-ZIP zip 3.0, 7-Zip 23.01 (/usr/lib/7zip/7z), rar 7.x, bsdtar 3.7.2; xz 5.6.4 (built from the release tarball) for p_riscv.xz.

## lzip

| File | Made with |
|---|---|
| `p.lz` | `lzip -9 -c` of the payload |
| `p_multi.lz` | two `lzip -c` members of the two halves, concatenated |
| `p_plz.lz` | `plzip -c -B 8192` (several members) |

## zstd, lz4 (frames)

`zstd` and `lz4` frame files made with `zstd -19`, `zstd -q` per half (two frames), `zstd -B1024 --no-check` (many blocks),
the `zstandard` module with a trained dictionary (`p_dict.zst`, dictionary id 0x5EED, the dictionary is not shipped),
`lz4 -9`, `lz4 --no-frame-crc`, `lz4 -BX` (block checksums), two `lz4 -c` frames, `lz4 -B4 -BD` of twelve copies of the
payload (`big_b4.lz4`, several 64 KiB linked blocks) and `lz4 -l` (legacy). The skippable-frame, trailing-byte and damage
cases are made by the tests from these files.

## xz, bzip2

`p_arm64.xz` (`xz --arm64 --lzma2`), `p_arm64_delta.xz` (`--arm64 --delta=dist=4 --lzma2`), `p_x86.xz`, `p_crc64.xz`,
`p_sha256.xz` (`-C sha256`), `p_blocks.xz` (`--block-size=4096 -T1`, several blocks), `p_multi.xz` (two `xz -c` streams
with eight zero bytes of stream padding between them); `p.bz2` (`bzip2 -9`), `p_multi.bz2` (two bzip2 streams).

## 7z and zip members

Built from three files (`a.txt` = payload text part, `b.bin` = noise part, `c.bin` = code-like part) with 7-Zip 23.01 (the Ubuntu
`7zip` package): `t_arm64.7z` (`-mf=ARM64 -m0=lzma2`), `t_swap4.7z`, `t_swap2.7z`, `t_deflate64.7z`, `t_bcj.7z`;
`t_deflate64.zip` (`-tzip -mm=Deflate64`), `t_xz.zip` (`-mm=XZ`), `t_lzma.zip`, `t_bzip2.zip`. Time stamps are switched off so the
files rebuild identically.

## lzma-alone

`p_lc0.lzma` (`xz --format=lzma --lzma1=lc=0,lp=2,pb=0`) and `p_lc4.lzma` (`lc=4,lp=0,pb=4`): properties bytes outside the usual four.

## ar thin

`thin.a`: `ar rcsT thin.a a.txt b.bin c.bin` (GNU binutils 2.42) over the three archive-fixture files.

## rar

`solid_empty.rar`: `rar a -ma5 -s -m3` (RAR 7.x for Linux, trial) over a.txt, an empty file, b.bin, c.bin; a solid RAR5 archive with an empty member.

## lrzip

`p_lzo.lrz` (`lrzip -l`, lrzip 0.651) and `p_zpaq.lrz` (`lrzip -z`).

## lib/ (third-party samples)

Small archives copied unchanged from the libarchive test suite (https://github.com/libarchive/libarchive, `libarchive/test/*.uu`,
BSD-2-Clause, uudecoded) and named `7zip_<case>.7z` here (original `test_read_format_7zip_<case>.7z`). They cover 7z coder
chains the 7-Zip command line used here cannot write: Deflate/bzip2/PPMd followed by a delta, branch or ARM64 filter,
the 7-Zip-zstd fork's Zstandard coder, and two LZMA2 coders in series. The expected SHA-256 values in
`tests/test_cod_sevenzip.py` come from `7z x` (7-Zip 23.01) and, for the Zstandard coder 7-Zip 23.01 does not know,
from `bsdtar -x` (libarchive 3.7.2).

## compress

`p_sparse.Z`: `compress -c` (ncompress 4.2.4.4) of 6 MiB of zeros, the payload, 6 MiB of zeros.

`lib/cpio_odc_cp866.cpio` is libarchive's `test_read_format_cpio_filename_cp866.cpio` (an odc archive whose name is in a DOS code page); expected content hash from `bsdtar -x`.

`lib/lha_oversize_header.lzh` (libarchive `test_read_format_lha_oversize_header.lzh`) and `lib/lha_trailing_junk_header.lzh` (libarchive `test_read_format_lha_filename_utf16.lzh`): LHA archives whose last header is unusable; expected hashes from `lha x` (lhasa-compatible lha 1.14).

## lzop

`p.lzo` (`lzop -c -9`), `p_crc32.lzo` (`--crc32`), `p_parts.lzo` (two `lzop -c` files, one after the other); lzop 1.04.

`lib/7zip_riscv_{lzma1,lzma2,deflate}.7z`: libarchive's `test_read_format_7zip_{lzma1,lzma2,deflate}_riscv.7z` (the RISC-V branch filter; 7-Zip 24.07 wrote them). Expected CRC-32 F7ED24E7 of the single 8488-byte member is the one stored in the archive header (`7z l -slt`); 7-Zip 23.01 and bsdtar 3.7.2 cannot decode the filter.

`p_riscv.xz`: `xz --riscv --lzma2=preset=6 -c` with xz 5.6.4 built from the release tarball (https://github.com/tukaani-project/xz/releases/tag/v5.6.4, outside the repo).
