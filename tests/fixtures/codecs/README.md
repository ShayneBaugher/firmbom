# Codec fixtures

`manifest.json` lists, per codec and case, the length and SHA-256 of the original data. Each `<codec>/<case>.bin` is
the output of the codec's *reference compressor* for that original; the originals are not stored (they are
regenerated deterministically by the build script and only their hash is kept).

Build (WSL `binsbom`, Ubuntu 24.04, gcc 13): the reference sources were cloned to `D:\firmbom-work\ux\dl\mcu\src` and
compiled by `ref.c` (a 100-line driver: read a file, call the reference compressor, write the result).

| Codec | Reference compressor | Version |
|---|---|---|
| fastlz1, fastlz2 | `fastlz_compress_level(1|2)` from https://github.com/ariya/FastLZ | master, 2026-12 |
| heatshrink | `heatshrink_encoder.c` from https://github.com/atomicobject/heatshrink (dynamic allocation), window/lookahead (8,4) (10,4) (11,5) (12,4) (7,3) (9,3) | master, 2026-12 |
| lzf | `lzf_compress` from Ubuntu `liblzf-dev` 3.6-4 | 3.6 |
| lz4 | `LZ4_compress_default` (block format) from Ubuntu `liblz4-dev` | 1.9.4 |
| lzjb | `zfs_lzjb_compress_buf` from OpenZFS `module/zfs/lzjb.c`, compiled with a small shim for the ZFS headers | master, 2026-12 |
| qlz1, qlz2, qlz3 | `qlz_compress` from QuickLZ 1.5.0 (https://github.com/robottwo/quicklz mirror of the 1.5.0 `quicklz.c`), `-DQLZ_COMPRESSION_LEVEL=n -DQLZ_STREAMING_BUFFER=0` | 1.5.0 |
| lzss | **A re-implementation**, `lzss_encode` in `ref.c`, of Okumura's `LZSS.C` encoder format (his site could not be reached from the build machine). It is brute force instead of a binary tree, and checks each candidate against the decoder's own ring-buffer behaviour. It is not Okumura's code, so this codec is verified against a second reading of the format, not against his program. | n/a |

Cases: `text` (repeated word list), `records` (packed little-endian records), `runs` (long runs), `short` (32 bytes),
`far` (a 9.5 KB random block repeated after 3 KB: a match farther than 8191 bytes, FastLZ level 2's far form and
QuickLZ's long distances), `tiny`. Not every codec compresses every case; a case the compressor refused is absent.

`qpress_sample.qpress` is `quicklz.c.qz` from the QuickLZ distribution (`src/qpress/` of the repository above): an
archive written by the `qpress` tool itself, holding one file `quicklz.c` as QuickLZ packets with adler32 checksums.
The checksums prove the decode; its original text begins with the library's own comment.
