# Lane notes: codec (compression codecs and archive formats)

Branch `u2/codec`. Everything below was measured, not read off the code: about 280 samples were written with the
reference tools (7-Zip 23.01, xz 5.4.5 and 5.6.4, zstd 1.5.5, lz4 1.9.4, lzop 1.04, lzip/plzip 1.11, bzip2, bzip3 1.4.0,
brotli 1.1.0, GNU tar 1.35, GNU cpio 2.15, bsdtar/libarchive 3.7.2, Info-ZIP zip 3.0, rar 7.x, arj, lha, gcab, mkisofs,
xorriso, ncompress, pigz, lrzip, zpaq, ar) and every one was scanned with `Extractor.scan`; a second set of 519
third-party files (the libarchive test suite) was compared with bsdtar, 7-Zip, lha and cabextract output. "Opened"
means the extracted members' SHA-256 equal the reference's. Scratch tooling (generator, matrix runner, comparer) lives
outside the repo; the regression fixtures are in `tests/fixtures/cod/` (README there says how each was made).

## Matrix: what firmbom does now

| Format / variant | Status | Verified against |
|---|---|---|
| gzip: multi-member, trailing junk or zeros, FHCRC, extra/name fields, bgzf, pigz (rsync, zlib/`.zz`) | opened | `gzip`, `pigz` |
| gzip cut short | named, warns "ended before its trailer" (prefix kept) | |
| bzip2: single, multi-stream, trailing data | opened (multi-stream is new) | `bzip2` |
| bzip3 | not decoded (no handler); stays unknown | |
| xz: all check types, blocks, multi-stream and zero padding (new), x86/ARM/ARMThumb/PPC/SPARC/IA64/delta | opened | `xz` 5.4.5 |
| xz: ARM64 (new), RISC-V (new) | opened, every block header CRC, size, check, index and footer verified | `xz --arm64`; RISC-V stream from xz 5.6.4 |
| lzma-alone: default properties | opened | `xz --format=lzma` |
| lzma-alone: any properties byte (new, `cod_lzmaprops.py`) | opened, at the start of a file only (not carved) | `xz --lzma1=lc=..` |
| lzip: one or many members, plzip (new, `cod_lzip.py`) | opened, CRC-32, data size and member size of every trailer verified | `lzip`, `plzip` |
| zstd: all levels, multi-frame, no checksum, skippable frames first (new), trailing bytes (new) | opened (`cod_frames.py`, frame lengths from block headers) | `zstd` |
| zstd frame that needs a dictionary | named, warns "needs dictionary N" | |
| lz4 frame: block sizes, block checksums, content size, linked blocks, skippable frames (new), several frames (new) | opened, header checksum (XXH32) verified | `lz4` |
| lz4 legacy | opened | `lz4 -l` |
| lz4 frame with an external dictionary (the CLI writes no dictionary id) | not opened | |
| lzop: all levels, adler32/crc32 (block checksums now verified), files back to back (new) | opened | `lzop` |
| compress (`.Z`): 9-16 bits, block mode, expands hugely in its first 16 KiB (new) | opened | `compress`, `uncompress` |
| `.Z` with trailing zeros | named (ambiguous: zeros are valid padding codes) | |
| brotli `.br` | not identified: the format has no magic and the engine identifies by magic only | |
| raw deflate, zlib with a preset dictionary | not identified (no magic / dictionary unknown) | |
| lrzip: gzip, bzip2, stored back ends | opened (MD5 verified) | `lrzip` |
| lrzip: LZO back end (new) | opened (MD5 verified) | `lrzip -l` |
| lrzip: ZPAQ back end | named | |
| 7z: copy, LZMA, LZMA2, PPMd, bzip2, deflate; BCJ, BCJ2, ARM, ARMThumb, PPC, SPARC, IA64, delta; solid, empty files, header compression, symlinks | opened | `7z` 23.01 |
| 7z: Deflate64 (new), ARM64 (new), RISC-V (new), Swap2, Swap4 (new) | opened, archive CRC-32 checked | `7z`; RISC-V against the stored CRC (7-Zip 24.07 samples) |
| 7z: Deflate, bzip2, PPMd, Zstandard or copy followed by BCJ/ARM/.../delta/ARM64 filters; two LZMA2 coders in series (new) | opened | `7z` 23.01 on 79 libarchive samples |
| 7z: the 7-Zip-zstd fork's Zstandard coder (new) | opened | `bsdtar` |
| 7z: AES | named | |
| 7z: PPMd with 1 GiB model | named (over the 64 MiB limit) | |
| zip: stored, deflate, bzip2, LZMA (python's zipfile); zip64, data descriptors, comments, UTF-8 names, bsdtar/7z-written | opened | `zip`, `bsdtar`, `7z` |
| zip: Deflate64, XZ (new); zstd (new, hand-built zip: no writer exists) | opened, size and CRC-32 checked | `7z` (Deflate64, XZ) |
| zip: version-needed word with a host byte, e.g. 0x314 (new) | opened (the probe used to refuse them) | libarchive samples |
| zip: stub in front, directory offsets from file start (`zip -A`) or from archive start (new) | opened | `zip -A` |
| zip appended to an ELF (self-extractor; new, `cod_elfzip.py`) | opened as `payload.zip` | `zip` + ELF |
| zip: central directory missing or cut (new, `cod_zipscan.py`) | members read from local headers (stored, deflate, bzip2, zip64, data descriptors); only CRC-verified members are emitted; a cut last member is kept as `<name>.partial` | python `zipfile` |
| zip: PPMd (98), shrink/reduce/implode (1-6), AES, ZipCrypto | named, not decoded | |
| tar: gnu, ustar, pax, old gnu, star, sparse, concatenated, hard links, xattr, long names; under gz/bz2/xz/zst/lz4/lzma/lzo/lz/Z | opened | GNU tar, bsdtar |
| tar V7 (no magic, no `ustar`) and `cpio -H tar` | not identified | |
| cpio: newc, crc, odc, binary (both byte orders), hpodc, ustar-style, concatenated, hard links; legacy code-page names (new) | opened | GNU cpio, bsdtar |
| ar: gnu, bsd, long names, deb | opened | `ar`, `bsdtar` |
| ar thin (new, `cod_arthin.py`) | named; member paths listed as references (the data is in other files) | `ar rcsT` |
| ARJ, LHA (lh0/5/6/7, header levels 0-3; a damaged later header keeps the earlier members, new), RAR 3/4/5 (incl. blake2, recovery record, solid with an empty member (new)), CAB (stored, MSZIP, LZX), squashfs, xar, ISO 9660 (plain, Joliet, Rock Ridge, El Torito, multisession, UDF bridge, xorriso, hybrid) | opened | `arj`, `lha`, `rar`, `cabextract`, `7z`, `mkisofs`, `xorriso`, `bsdtar` |
| RAR: encrypted data or headers | named | |
| ISO with zisofs (RR `ZF`) | named only: `fs_optical.py` is another lane's file | |
| ARC (`.arc`), zpaq, mtree, WARC, shar | named (text/script/zpaq) or unknown | |

Counts of the 244 generated samples (final run): 212 open (one more, a zip with Unicode names, opens with every
member present but under names the comparison script does not match), 15 named for a stated reason (encryption, ZPAQ,
thin ar, zisofs, text manifests, a cut gzip), 3 partial (the encrypted or PPMd members of a zip or 7z are named, the
rest open) and 13 unknown (brotli x4, bzip3 x3, raw deflate, zlib with a dictionary, lz4 with a dictionary, V7 tar,
`cpio -H tar`, ARC).
## Third-party corpus (libarchive test suite)

519 `*.uu` samples were decoded (458 archives or streams of the formats above; the rest are text). 192 gave no
reference extraction (the reference failed or the sample is deliberately unreadable) and were not compared. Of the 266
compared, firmbom's output equals the reference's in 223, differs in 34 and is partly different in 9 (the reference was
bsdtar, 7-Zip, `lha` or `cabextract`, whichever reads the format best). The 43 differences are: encrypted members
(named, correct), crafted-malformed samples firmbom refuses on purpose (CRC mismatch, declared sizes of gigabytes, cut
data, bad Huffman tables), RAR multi-volume parts opened one at a time, ISO zisofs, PPMd8 zip, mtree/WARC (named text),
tar V7, and cases where bsdtar was the wrong reference (bsdtar 3.7.2 mis-decodes 7z ARM/ARM-thumb/IA64/PPC/delta
filters and fails on RISC-V; GNU tar, `7z`, `lha` and `cabextract` agreed with firmbom there). Real defects found this
way and fixed: 7z chains with a non-LZMA first coder (all 79 comparable 7z samples now match 7-Zip), the zip probe's
version check, a `.Z` probe on sparse data, odc cpio names above 127, lha with a bad later header, multi-file lzop
streams, an empty member of a solid RAR5 archive.

## Rules the decoders follow

* A decoder's output is emitted only when something independent agrees: the format's own checksum (lzip trailer, xz
  check, zstd/lz4 content checksum, gzip trailer, lzop block checksums, zip/7z/rar CRC-32, lrzip MD5), an exact length,
  or the validated inner format. Otherwise nothing is emitted and a warning is raised.
* New code never reads without `ctx.check()` in a loop, never trusts a declared length for an allocation (dictionaries
  capped at 256 MiB, in-memory decoding bounded by the file budget), and sets `ctx.consumed`.
* Probes are strict and only say "not this format".

## New modules

`cod_stream.py` (chunked reader and bounded feed loop), `cod_lzip.py`, `cod_frames.py` (zstd and lz4 frames),
`cod_xz.py` (xz container with ARM64/RISC-V), `cod_filters.py` (ARM64, RISC-V, Swap2/4), `cod_inflate.py`
(Deflate/Deflate64 in Python, about 4 MB/s), `cod_zipmethods.py`, `cod_zipscan.py`, `cod_elfzip.py`, `cod_lzmaprops.py`,
`cod_arthin.py`.

## What is still open

* **Needs an engine change (not in this lane):** identifying magicless streams: brotli `.br` (4 samples), raw deflate,
  zlib with a dictionary, V7 tar and `cpio -H tar`. An empty-magic handler would be probed for every file; a proper
  "probe by name/extension" hook belongs in `engine.py`.
* **Not decoded:** bzip3 (BWT + arithmetic coder, no writer-independent test yet), zip PPMd (method 98, PPMd var. I),
  shrink/reduce/implode, ZPAQ (lrzip back end and `.zpaq`), lz4 frames with an external dictionary, ARC.
* **Other lanes:** zisofs (RR `ZF` and the `ZISOFS` header) in `fs_optical.py`.
* **Unverified:** the 7-Zip-zstd fork's LZ4, Brotli, LZ5 and Lizard coders (no writer here; only Zstandard checked);
  RISC-V in an xz stream *after* another filter (the decoder runs an own filter only in first position).
* Zip names without the UTF-8 flag are decoded as CP437 (the format's rule); archives made on a CJK system show as
  mojibake, as `unzip` would show them.

## Fuzzing

`python -m bench fuzz <handler> --seconds 60 --seed 1` ran for `lzip`, `zstd`, `lz4`, `ar-thin`, `lzma-props`,
`elf-appended-zip`, `xz` and `zip`: 8 to 156 thousand executions each, no crash, hang or memory finding (output in
`D:\firmbom-work\u2\dl\codec\fuzz`). The brief asks for about 120 s; 60 s was used. For `lzop`, `7z`, `cpio`, `lzh`,
`compress` and the RISC-V paths `bench fuzz` could not be started in reasonable time on the shared machine (its seed
selection indexes the tuning images and stalled for more than ten minutes), so a separate deterministic mutation run
was made instead: 120 mutants (bit flips, byte and 32-bit overwrites, deletions, insertions, truncation) of each of ten
fixtures (lzop single and multi-file, 7z with Zstandard + BCJ, chained LZMA2, RISC-V, odc cpio, lha, sparse `.Z`,
RISC-V xz, Deflate64 zip) scanned end to end: no exception escaped, slowest scan 6.4 s (a mutated 12 MB `.Z`).
The mutation script is outside the repo (`dl/codec/minifuzz.py`).