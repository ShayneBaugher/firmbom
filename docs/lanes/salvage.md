# Lane notes: salvage (odd headers, transforms, damaged and unknown data)

Branch `unpack/salvage`. Scope: `src/firmbom/extract/engine.py`, `extract/unmask.py`, `extract/salvage/`, tests
`tests/test_salvage_*.py`, fixtures `tests/fixtures/salvage/`, `bench/odd/`, these notes.

## The odd-input set (`bench/odd/`)

`python bench/odd/build.py` writes, under `D:\firmbom-work\ux\dl\salvage\odd`, fifteen base images built from invented
content (seed fixed) and 18 variants of each, plus 9 controls. Base images: squashfs, ext2, jffs2, cramfs, FAT, UBI
(mksquashfs, mke2fs, mkfs.jffs2, mkfs.cramfs, mkfs.vfat + mcopy, mkfs.ubifs + ubinize, in WSL `binsbom`), cpio, tar,
zip, gzip, uImage, FIT (Python), and three formats whose handlers are `carvable = False` (EROFS with mkfs.erofs, UDF
with `genisoimage -udf`, GPT with sgdisk around the squashfs): `erofs`, `udf`, `gpt`.

Variants: `plain`; `hdr64`/`hdr512`/`hdr4096` (an invented vendor header: magic, version, header size, u32 LE payload
length at offset 8, CRC-32 of the payload at offset 12); `hdr_random` (256 random bytes in front); `swap16`, `swap32`,
`bitrev`; `ilv_cat` (even bytes then odd bytes in one file) and `ilv_pair` (a directory with `<fmt>_hi.bin` and
`<fmt>_lo.bin`); `xor4`, `xor16`; `magic` (first magic byte changed); `trunc10` (last 10% cut off); `lzma_alone`
(13-byte header, unknown size), `lzma_raw5` (props byte + dict size, then the raw stream), `deflate_raw`, `zlib_bad`
(zlib stream with a wrong FCHECK). Controls (must produce no find): random 128 KiB and 1 MiB, random with 0xFF blocks,
xz / gzip / bzip2 / zstd / LZMA-alone / raw-deflate of random bytes.

`python bench/odd/measure.py --jobs 3 --out <result.json>` scans every file (in process, `isolate=False`) and records
opened / partial / named / lost (controls: clean / FALSE_FIND) and seconds. "Opened" means every expected file hash is
among the scan's blobs, so it is a content check, not a format label.

## Baseline (starting commit 9ae46295, main 7e585b23)

Per variant, over the 15 base formats (controls: 1 file each). Scan seconds total 62.7 for 279 files.

| variant | opened | partial | named | lost |
|---|---|---|---|---|
| plain | 15 | 0 | 0 | 0 |
| hdr64 | 14 | 0 | 0 | 1 |
| hdr512 | 14 | 0 | 0 | 1 |
| hdr4096 | 13 | 0 | 0 | 2 |
| hdr_random | 14 | 0 | 0 | 1 |
| swap16, swap32, bitrev, ilv_cat, ilv_pair | 0 | 0 | 0 | 15 each |
| xor4 | 4 | 0 | 0 | 11 |
| xor16 | 3 | 0 | 0 | 12 |
| magic | 3 | 4 | 1 | 7 |
| trunc10 | 4 | 6 | 2 | 3 |
| lzma_alone | 15 | 0 | 0 | 0 |
| lzma_raw5 | 0 | 0 | 0 | 15 |
| deflate_raw | 0 | 0 | 2 | 13 |
| zlib_bad | 0 | 0 | 2 | 13 |
| controls (9 files) | 0 | 0 | 0 | 0 (all clean, no false find) |

The header losses are the start-only formats (EROFS behind every header, UDF behind 4096). Several lost files carry no
mark at all (a truncated squashfs, an altered squashfs magic): the silent cases item 6 targets.
