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
`bitrev`; `ilv_cat` (even bytes then odd bytes in one file) and `ilv_pair` (a stored zip with `<fmt>_hi.bin` and
`<fmt>_lo.bin`; the baseline for it was a directory); `xor4`, `xor16`; `magic` (first magic byte changed); `trunc10` (last 10% cut off); `lzma_alone`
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

## After (commit 17872a12), same set

| variant | opened | partial | named | lost |
|---|---|---|---|---|
| plain | 15 | 0 | 0 | 0 |
| hdr64, hdr512, hdr_random | 15 each | 0 | 0 | 0 |
| hdr4096 | 14 | 0 | 0 | 1 (udf) |
| swap16, swap32, bitrev, ilv_cat, ilv_pair | 15 each | 0 | 0 | 0 |
| xor4 | 12 | 0 | 0 | 3 |
| xor16 | 10 | 0 | 0 | 5 |
| magic | 8 | 3 | 0 | 4 |
| trunc10 | 4 | 6 | 2 | 3 |
| lzma_alone, lzma_raw5, deflate_raw, zlib_bad | 15 each | 0 | 0 | 0 |
| controls (9 files) | all clean, no false find | | | |

CPU for the 279 files: 22.7 s before, 33.7 s after (about +40 ms per unknown blob; wall-clock timings are noisy on
the shared machine, so CPU seconds are the measure). 300 synthetic random / text / compressed cases (`fp2`-style):
no false transform, stream or altered-magic find except one planted MBR signature in synthetic text.

## What each step does

1. **Start-only formats** (`salvage/startonly.py`): the magics of the handlers with `carvable = False` are searched in
   the first 64 KiB and in every gap; a hit counts only when the handler's own probe validates. Magics under 4 bytes
   are tried only at common header ends. Child meta `salvage.method = start_only`.
2. **Vendor headers** (`salvage/header.py`): when the payload begins after an unknown header, `meta.vendor_header`
   records header size, length field (offset, width, endianness, meaning), checksum field (CRC-32, Adler-32, CRC-16,
   byte sums; 32-bit matches are marked `verified`), strings. Descriptive only.
3. **Transforms** (`salvage/transform.py`, `steps.py`, `unmask.py`): byte swap 16/32, bit reversal, even/odd
   de-interleave (one file, or two sibling files named hi/lo, high/low, even/odd, uN/uM), extended XOR keys (known
   magics as cribs, padding runs). A transform is applied only when the transformed bytes carry a format whose
   handler validates. Child `@0x0.<kind>` with `meta.transform`.
4. **Header-less streams** (`salvage/streams.py`): raw LZMA (plausible properties and dictionary), raw deflate and a
   zlib stream with a damaged header, tried at bounded offsets; accepted only with an end marker, a trailer check
   or a known format in the output. Otherwise the attempt is listed in `meta.stream_attempts`.
5. **Altered magics** (`salvage/magics.py`): squashfs 4 (version, block size/log, compression), cramfs signature,
   uImage header CRC (with or without the constant magic), JFFS2 node header CRC with the standard magic put back,
   UBI erase-counter and volume header CRC. The standard magic is restored in an overlay, the format's own handler
   must validate the image, and the child is stored with the restored bytes; `meta.salvage.magic_patched` records the
   original bytes. The input file is never changed.
6. **Unknown regions** (`salvage/report.py`): `meta.unknown_regions` for every recorded gap of a firmware-level file
   (and for a small unexplained file): offset, size, entropy, what it looks like and up to three guesses (a magic
   found whose handler did not validate, with the reason, e.g. truncated: header declares N bytes and M follow; a
   decoded but unconfirmed stream; or "nothing found" with what was tried).

Every step is bounded; caps are recorded in `limits_hit` ("start-only salvage capped", "transform search stopped",
"stream search stopped", "altered-magic salvage capped", "unknown-region report lists the first 32 of N").

## Known limits

- XOR with a long key over content with no padding (gzip, uImage, zip, FIT, cpio here) gives no recoverable key.
- Magics deeper than 40 KiB are not searched in transformed data; the search is by sample, then verified in full.
- `udf__hdr4096`: the `udf-unread` handler accepts a UDF volume at offset 0 behind a 4096-byte header and names the
  file, so the start-only step never runs (handler outside this lane).
- The `mbr` probe accepts any plausible partition entry, so short magics are limited to common header ends.
- Altered magics are handled for squashfs, cramfs, JFFS2, uImage, UBI. ext2, FAT, EROFS and FIT with a changed magic
  stay lost (they are reported in `unknown_regions`).
- Truncated images that a handler names (squashfs-unread, dtb) keep that name and its own warning.
