# Lane notes: codec, round 10 (u10/codec)

Scope: `codecs/*`, `handlers/cod10_*`, `handlers/cod7_mam.py`, `tests/test_cod10_*`, `tests/fixtures/cod10/*`. Fixture recipes:
`tests/fixtures/cod10/README.md`. Downloads and scratch: `D:\firmbom-work\u10\dl\codec` (scripts `s\mk*.sh`, scan outputs
`s\scan*.txt`, bzip3 1.5.1 source in `bzip3\`, Raspberry Pi `start*.elf` in `rpi\`).

## What was added

| Item | Code | State | Verified against |
|---|---|---|---|
| MAM probe false positives | `codecs/msxca.py::check_huffman_header`, `handlers/cod7_mam.py` | The probe reads the first block's 256-byte code-length table and claims only a complete prefix code (a single coded symbol is the one exception). The three stray `MAM\x04` windows in `start.elf`, `start4.elf`, `start_x.elf` (public raspberrypi/firmware, master) are now refused (their tables are over-subscribed 38 times). `start_cd.elf` holds no such window | Both real Windows files of round 7 (notepadpp.pf, ten-block superfetch.mam: every block's code is exactly complete) still open; random `MAM\x04` blobs refused. 5 tests (`tests/test_cod10_mam.py`) |
| SZDD (`COMPRESS.EXE`, `.ex_`/`.dl_`) | `codecs/szdd.py`, `handlers/cod10_szdd.py` (`szdd`) | Opened. Accepted only when the stated size is reached and every input byte is used. The dropped last character of the name is restored when the source name ends in `_` and the header holds it. 1-byte-over matches, trailing bytes, truncation: refused | Debian `mscompress` 0.4 writes, its `msexpand` reads (same package, separate programs from this code): 5 files (text, 100 KB zeros, random, 150 KB words, 142 KB ELF) expanded by `msexpand` equal the originals and equal firmbom's output byte for byte. `mscompress` mis-compresses a 1-byte file; that input is not used. 14 tests (`tests/test_cod10_szdd.py`) |
| bzip3 (`.bz3`) | `codecs/bzip3.py`, `handlers/cod10_bzip3.py` (`bzip3-unpack`, priority 60, beats the round-3 named handler `cod3_named.py`) | Opened up to 4 MiB of original data per stream (the pure-Python context-mixing coder runs at about 70 KB/s); larger streams are named with the frame facts and the reason (as before). Every block must match its CRC-32C; a damaged or cut block ends the output, the blocks before it are kept, the failure is reported. Stored (<= 64 bytes), RLE, RLE+LZP blocks decoded; the LZP-only and plain models (no RLE) follow the same code paths but the reference encoder never chose them for the data tried: not verified on a sample | The reference `bzip3` 1.4.0 (Ubuntu 24.04, WSL) wrote 11 files (empty, 11-byte, text, ELF, zeros, random, runs, repeat, 3-block mix, 6 MiB zeros) and read each back; firmbom's output equals the originals (SHA-256) for all of them. Layout and constants read from the LGPL library source (1.5.1) and the project's `doc/file_format.md`; the decoder is an independent rewrite. 21 tests (`tests/test_cod10_bzip3.py`) |

## Survey (what firmbom already opens, tested with real producers)

Written in WSL binsbom with 7-Zip 23, libarchive `bsdtar`, `xz`, `zstd`, `lz4`, `lzop`, `brotli`, `bzip2`, `pigz`, `lrzip`, `arj`,
`dpkg-deb`, `rpmbuild`, `cpio`, `mkfs.ubifs`/`ubinize` and `mkfs.ext4`; each sample was scanned with firmbom. All of these open and
show the members: zip (deflate, deflate64, bzip2, lzma, ppmd, store, zip64), 7z (LZMA, LZMA2, PPMd, BZip2, Deflate, Copy, Delta, Swap4,
BCJ, BCJ2, ARM64, solid), xz (every BCJ filter, delta, multi-block, any check), lzma-alone, raw `.lzma` with odd lc/lp/pb, zstd (windows,
checksums, `--long`), lz4 (frame, legacy, dependent blocks), lzop, brotli (`.br`), bzip2 (multi-stream), gzip (multi-member, rsyncable),
zlib, lrzip, ARJ, WIM, xar, cpio (newc, crc, odc, bin, hpbin, ustar), tar (gnu, pax, ustar, Samsung `.tar.md5` trailer), `.deb` (gz,
xz, zstd, none), rpm (gzip, xz, zstd, bzip2, lzma), `.ipk` (ar and tar.gz), Alpine-style multi-member gzip `.apk`, Android block OTA
(`new.dat`, `new.dat.br`, `transfer.list`), UBI and UBIFS (none, lzo, zlib, zstd; 2 KiB and 4 KiB pages; static and dynamic volumes),
compressed disk images (`.img.gz/.lz4/.xz/.zst`). Gaps found: SZDD and bzip3 (done above).

## Still closed, and why

* **Zstandard frames that need a reference** (`zstd --patch-from`, a dictionary the file does not hold): a frame with a dictionary id
  is already named by `cod_frames.py`; a `--patch-from` frame has no id and ends as `data`. Naming it needs a change in
  `handlers/cod_frames.py` (outside this lane); a damaged frame cannot be told from a reference frame without that handler's decode.
* **7z coder chains in a reversed order** (`7z a -m0=LZMA -m1=BCJ`: the filter listed second): `7z t` accepts it, firmbom warns
  "unsupported coder 03030103". Real archives list the filter first; only hand-built command lines produce this.
* **KWAJ and the QBasic `SZ` variant, CHM (ITSF)**: no producer in WSL (7-Zip cannot write CHM, no `chmcmd`), so nothing to verify
  against; not started.
* **Raw LZMA2 / raw Zstandard blocks without any header**: no signature to detect.
* **LZX delta / PA30, LZS, Courgette**: unchanged from round 9 (no independent producer).
* Android payload `REPLACE_ZSTD`-style operation types and delta operations stay as in `and_payload.py` (no producer to build a payload).

## Fuzz

`bench fuzz` was not run (it rebuilds the seed index with a scan of the tuning images, which the shared-machine rules forbid, as in
rounds 4, 7 and 9). In-process mutation instead (fixed seeds): SZDD 1,500 mutated files through the codec (slowest 0.04 s) and 60 full scans; bzip3 1,750 mutated streams through `decompress` (byte flips, truncations, damaged size words, appended noise; slowest 3.3 s) and 56 full scans, no exception other than `CodecError`. The first bzip3 run took up to 18 s per scan on a damaged size word that stated a large output for a few bytes of body; the codec now refuses a coder output over 2,048 times its body (real data is far below that) and the handler caps a stream at 4 MiB of original data.

## Downloads (`D:\firmbom-work\u10\dl\codec`)

raspberrypi/firmware `boot/start*.elf` (GitHub, master), bzip3 1.5.1 release tarball (GitHub kspalaiologos/bzip3, for the
format source only), Ubuntu packages in WSL (`mscompress`, `rpm`, `fakeroot`).

## Outside this lane

* `handlers/cod_frames.py`: name a zstd frame whose first block cannot be decoded for lack of reference data (see above).
