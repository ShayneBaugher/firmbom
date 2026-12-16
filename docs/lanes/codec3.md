# Lane notes: codec, round 3 (codecs, archives, fuzz seed coverage)

Branch `u3/codec`. Scope: `bench/fuzzall/`, `handlers/cod3_*`, `cod_*`, `archives.py`, handler crash fixes with a
`tests/test_hard_*` case, `tests/fixtures/cod3/`, `tests/fixtures/hard/`.

## 1. Fuzz seed index cache (`bench/fuzzall/seedcache.py`)

`bench.fuzz.g_magic_index` rebuilt the whole index (one mmap scan of the 75 tuning images, 2.8 GB) whenever the set of
all handler magics changed, i.e. after any lane added a handler. `bench.fuzzall` now replaces it with an incremental
cache in `<bench data root>/fuzz/seed-index-v2.json`: per image (identified by the SHA-256 of its bytes, remembered by
path + size + mtime) and per magic, so a run scans only the (image, magic) pairs it has not seen. First run on this
machine: 914 s (loaded machine); every later run 0.6 s. `tests/test_hard_seedcache.py` covers incremental scans, renamed
copies, changed images and a corrupt cache file. Also: `bench.fuzzall` fuzzes appended-archive handlers (`rar-sfx`) at
the offset their probe reports, and reads committed seeds (`tests/fixtures/hard/seeds/<handler>/*.bin[.gz]`).

## 2. Seeds for the 49 handlers without one

47 now have committed seeds (1.1 MB in `tests/fixtures/hard/seeds/`, README there). Method: `bench/fuzzall/capture.py`
(a pytest plugin that records every region a handler's probe accepts, including images built in memory) run over the
existing tests, `mkseeds.py` to curate, `seedbuild.py` for `f2fs` (the f2fs test builder with packed layout constants),
`rar-sfx` (stub + committed RAR) and `inno` (a synthetic Inno Setup 6.2.2 installer written from the layout
`handlers/inno.py` documents; no Windows compiler here). Not seeded: `arc_split` (needs sibling files on disk) and
`dex-embedded` (never matches at offset 0). `tests/test_hard_seeds.py` checks every seed is accepted by its handler.

Fuzz run (40 s per handler, `--seed 1`, output `D:\firmbom-work\u3\dl\codec\fuzz`): 47 handlers, 2k to 12k inputs each.

| Finding | Verdict |
|---|---|
| `vendor-boot` untyped `struct.error` (ramdisk table cut short) | fixed, `tests/test_hard_round3.py` |
| `hang` in `ace_named`, `amlogic-upgrade` | machine-load stalls: replay in 0.01 s and 0.39 s |
| `partial` in `esp-partition-table`, `esp8266-image` | by design (merged images end after the last written byte; later partitions are recorded as absent) |
| `partial` in `snappy` | inherent: a framed stream has no end marker, a cut at a chunk boundary is a complete stream |

No crash, hang or over-allocation remained. The new handlers were fuzzed separately (90 s each, `--seed 1`, output `fuzz2`): `zisofs` 22.8k inputs, `bzip3` 23.4k, `arc` 6.7k, `zip` (with the Shrink/Reduce/Implode seeds) 7.5k: no finding.

## 3. Codecs and archives

| Format | Result | Verified how |
|---|---|---|
| zisofs (`cod3_zisofs.py`) | opened, block by block, exact lengths | `mkzftree` 1.0.7 files (text, zeros, random, mixed, empty, single-file mode) equal the originals |
| zip Shrink (1) (`cod3_zipold.py`) | opened | `unzip -t` (Info-ZIP 6.00) on 3 archives incl. 13-bit codes and partial clears; third-party SHRUNK.ZIP |
| zip Implode (6), 2/3 trees, 4K/8K | opened | `unzip -t` on 4 archives; 3 third-party samples (commons-compress) match `unzip -p` |
| zip Reduce (2-5) | opened, **not verified on an independent decoder** | encoder written from APPNOTE; no reference decoder available (Debian unzip lacks Reduce, unar and 7-Zip refuse it); a source-built Info-ZIP unzip 6.00 was not run (the action was refused), so only self-consistency plus the member CRC-32 hold |
| ARC methods 1, 2, 3, 8, 9 (`cod3_arc.py`) | opened, CRC-16 and size checked | archives from `arc` 5.21q, read by `nomarch` 1.4 |
| ARC methods 4-7, 10, 11 | named, not decoded | no writer here, nothing to check against |
| bzip3 (`cod3_named.py`) | named (frame chain, block count, uncompressed size), not decoded | bzip3 1.4.0 output; the BWT + context-mixing coder exists only as LGPL-3.0 C source, no written spec |

Zip methods 1-6 are wired in through `cod_zipmethods.decode` (the zip handler already routes unknown methods there); the
zip probe now accepts methods 2-5.

## 4. Not done, and why

* **zip PPMd (98)**: needs a port of PPMd var. I (Ppmd8), about as large as `extract/ppmd7.py` (787 lines) with the same
  allocator-exactness requirements; no specification beyond the C source. Stays named.
* **zip PKWARE DCL implode (10)**, **ZPAQ** (needs a ZPAQL virtual machine and the CM components, a project of its own),
  **brotli framed**, **lzham**, **aPLib**, **UCL/NRV2**, **LZS**, **Quantum**, **LZNT1/Xpress**: not started. LZNT1,
  Xpress, LZS, Quantum, NRV2 and aPLib are streams used inside other containers (NTFS, WIM, CAB, UPX, packers) that have
  no standalone file signature, so they belong in those containers' handlers, not a codec handler; no reference writer
  was found for brotli framing (RFC 7932 has none), lzham or DCL.
* **snappy framed**: already handled (`compress_extra.py`, CRC-32C per chunk); python-snappy's framed writer is broken
  on Python 3.12 here, so no new reference file was made.

## 5. Outside this lane

* `bench/fuzz.py` (`select_seeds` reads at most 3000 fixture files and always rescans them per handler): the committed
  seeds route around it; fixing it there would remove the dependency on `tests/fixtures/hard/seeds`.
* Engine hook for magicless streams (brotli `.br`, raw deflate, V7 tar) is still open (unchanged from round 2).
