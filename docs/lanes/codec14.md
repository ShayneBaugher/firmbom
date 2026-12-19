# Lane notes: codec, round 14 (u14/codec)

Scope: `codecs/*`, `handlers/cod14_*`, `handlers/legacy_archives.py`, `handlers/arc*`, `tests/test_cod14_*`,
`tests/fixtures/cod14/*`. Scratch and reference data: `D:\firmbom-work\u14\dl\codec` (`s\gen*.py` generators, `v`, `v2`, `v3`, `v4`
variant sets of about 290 files, `verify*.txt` results, `fuzz*`). Recipes for the committed fixtures: `tests/fixtures/cod14/README.md`.

## Method

Re-survey of the list in the plan against the producers installable in WSL. For every variant a producer wrote the file, a
generator recorded the expected content (SHA-256 of the source or of each member) and `verify.py` scanned it with the
extractor and compared. 293 variants in four sets; only the cases below failed. Producers: GNU tar 1.35 (gnu, oldgnu, ustar, v7, pax,
posix; sparse 0.0/0.1/1.0, gnu `-S`, long names and links, big uid/gid, odd mtimes, no end blocks), bsdtar/bsdcpio (libarchive:
pax, ustar, gnutar, v7, zip, 7zip, cpio odc/newc, bin), GNU cpio 2.15 (newc, crc, odc, bin, hpodc, hpbin, tar, ustar, two
archives back to back), pax 2020 (cpio, ustar), binutils ar (GNU long names, deterministic, no symbol table, thin), bsdtar ar,
dpkg-deb 1.22 (gzip, xz, zstd, none, `--uniform-compression`, extreme, old 0.939 format), rpmbuild 4.18.2 (payloads gzip -1/-9,
bzip2, xz, xz -9e, lzma, zstd -3/-19, threaded xz/zstd, uncompressed; SHA-512 and MD5 file digests; RPM 3 header format;
`rpmsign` RSA/SHA512 signed packages; source packages with xz and zstd payloads), Info-ZIP zip 3.0 (stored, 1, 9, bzip2,
zip64 `-fz`, symlinks, no extra fields, ZipCrypto, streamed with data descriptors), 7-Zip 23.01 (zip with Deflate64, BZip2, LZMA,
PPMd, Copy, AES-256, ZipCrypto, timestamps; 7z with LZMA, LZMA2, PPMd, BZip2, Deflate, Deflate64, Copy, Swap4, BCJ, BCJ2, ARM, ARMT,
ARM64, PPC, SPARC, IA64, Delta, solid and non-solid, header compression off, encrypted headers and data, small
dictionaries, multi-volume, symlinks, SFX), plus python `zipfile` (zip64 forced, archive comments, odd extra fields, prefix stub,
trailing data, the strong-encryption flag set by hand), lz4 1.9.4 (frame levels, 64 KiB-4 MiB dependent and independent blocks, block and
content checksums, content size, legacy format, concatenated frames, skippable frames before, between and after), zstd 1.5.5
(levels 1 to 22, `--fast`, `--long`, `--rsyncable`, multithread, tiny window, no checksum, no content size, concatenated frames,
skippable frames, trained dictionary with and without dictionary id), plzip/lzip (levels 0-9, multi-member, trailing data, small
members, the long match length), xz 5.4.5 (x86, ARM, ARM-Thumb, ARM64, PowerPC, SPARC, IA64, Delta, all four checks, blocks, threads,
extreme, odd lc/lp/pb, stream padding, concatenated streams, `--format=lzma` with several properties), bzip2 (multi-stream, trailing data), gzip
and pigz (levels, independent blocks, rsyncable, zlib and zip wrappers, concatenated members, zero padding, trailing data, FEXTRA/FNAME/FCOMMENT/FHCRC
written by hand, BGZF), compress (ncompress, `-b 9` to 16), lzop (levels, `--crc32`, `-F`, no checksum, no name) and brotli (quality 0-11,
window 10-24). Truncated copies (50 % and 99 %) of gzip, xz, lzma, bzip2, zstd, lz4, lzip and brotli.

## Result

Everything above opens with content equal to the producer's, except the items below. Added:

| Item | Code | State | Verified against |
|---|---|---|---|
| Empty `.Z` file (3 bytes: header only) | `handlers/cod14_compress.py` (`compress-empty`, priority 59, subclass of `UnixCompress`) | **Opened** as an empty member. The round-1 probe wanted two bytes of codes, so the file fell through to the text fallback and no member was recorded. Takes exactly the 3-byte file with a valid flags byte | ncompress `compress -f` of an empty file; `uncompress` and `gzip -d` give an empty file. Fixture `empty.Z` |
| zstd file cut inside its first block | `handlers/cod14_zstdcut.py` (`zstd-truncated`, priority 59, not carved) | **Named, closed**: leaf `zstd-truncated`, warning with window, stated content size and dictionary id. Before: unexplained `data` (the stream reader yields nothing until a whole block is in, so the round-1 probe refused it, although lz4, xz, gzip, lzma, lzip and bzip2 files cut at the same place are all named). Strict probe: valid frame header, valid first block header, file ends inside that block, window within the decoder's cap; a frame with one whole block is the round-1 handler's | zstd 1.5.5 output cut at 8,000, 20,000, 30,569 and 9,000 bytes (fixture); 8 further cut positions of a python-zstandard frame; fuzz `bench fuzz zstd-truncated` 100 s, 7,992 executions, no findings |

The 31 small fixtures of `tests/fixtures/cod14` (351 KB) are regression tests of variants that already worked (xz ARM64/SPARC, blocks with SHA-256,
stream padding; lz4 dependent blocks with block checksums and legacy concatenation; skippable frames; lzip, bzip2, pigz, gzip header flags, lzop; compress -b 12;
pax 1.0 and GNU sparse files; cpio crc and odc; ar long names; zip data descriptors and zip64; deb with uniform compression; rpm payloads in four
compressions and a signed one). `tests/test_cod14_codec.py`: 37 tests.

## Found, outside this lane's scope (report)

* **xz filter chain with a branch filter after a Delta** (`xz --delta=dist=2 --arm64 --lzma2`): `handlers/cod_xz.py::_chain` accepts the ARM64 and
  RISC-V filters only as the first filter of the chain ("xz and 7-Zip always write it first"), so a file whose chain lists
  another filter first stays `data`, silently. Needs a decoder for Delta that runs after the own filter (the arrangement
  liblzma itself decodes). Reproduced with xz 5.4.5; not met in any 7-Zip output. Not fixed (file out of scope).
* **zstd dictionaries**: a frame with a dictionary id is named ("needs dictionary N, which the file does not hold") and a frame written with
  `--no-dictID` stays `data` (indistinguishable from a damaged frame without the dictionary). The dictionary could come from a
  file beside the input like the patch-from reference; that is `cod_frames.py` / engine territory. Not built.
* A legacy-format lz4 stream followed by a frame-format stream (`lz4 -d` reads both as one stream): the first is
  decoded, the rest is carved as its own `lz4` member, so every byte is recovered but as two members and with a gap warning.
* PPMd in zip (method 98) and 7z decodes at about 17 KB/s in the pure-Python `codecs/ppmd8.py` (a 1 MB member takes 58 s, 7z's PPMd7 about 50 KB/s). No
  defect, a cost; the member is bounded by the usual limits.

## Still closed, and why

* **`compress -b 9`**: ncompress 4.2 writes a stream that its own `uncompress` and `gzip -d` reject ("corrupt input" after 316 bytes
  of output), so the refusal is right. Concatenated `.Z` files are rejected by `gzip -d` too.
* **Brotli**: no signature; `--large_window` streams need a decoder with large-window support and a custom dictionary needs the dictionary: both stay `data` (the blind brotli
  probe only takes streams the Python module decodes). Truncated brotli is `data` for the same reason.
* **bzip2 randomised blocks**: no producer (bzip2 0.9.5 only); **pack** (`.z`, magic 1f1e), **RISC-V xz filter** (xz 5.4.5 has none, 7-Zip 23.01 rejects it), ZIP strong
  encryption (PKWARE SES: no producer; the flag is named, "compression method 8 is not decoded"; tested with a hand-set flag only) and tar
  `star` formats (no `star` package in the Ubuntu archive): **not verified on a real sample**.
* Thin `ar` archives (`ar rcsT`) are named (members live in other files), as before.
* A 5 GiB sparse tar member is stopped by the ratio guard (64 MiB), as designed.
