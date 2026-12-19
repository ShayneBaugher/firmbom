# Lane notes: harden, round 15 (fuzz, determinism, differential and bomb review over the round 14 additions)

Branch `u15/harden`. Scope: `src/firmbom/extract/*`, `bench/fuzzall/*`, `bench/fuzz.py`, `tests/test_hard_*`, `tests/fixtures/hard/*`.
Run outputs: `D:\firmbom-work\u15\dl\harden` (`fz1`, `fz2`, `fz3`, `det.json`, `det2.json`, `ref.json`, `fb.json`, `report.md`, `z64`, `ppmd`).
Tests: `tests/test_hard_round15.py` (5 cases, about 12 s).

## 1. Fuzz (`python -m bench.fuzzall`, hang limit 10 s, loaded machine)

| run | handler | seconds, seed: execs | findings |
|---|---|---|---|
| fz1 | rauc_bundle, zstd-truncated, compress-empty, odx-doc, arxml, ar, ar-thin, zstd, compress | 90/1: 13,389 / 10,382 / 63 / 1,215 / 2,205 / 21,145 / 6,846 / 15,400 / 3,767 | none |
| fz2 | mdf4, blf, dbc, ldf | 240/21 (second seed, longer): 25,621 / 18,966 / 12,360 / 6,848 | none |
| fz3 | zip (after the changes below), mdf4, blf, dbc | 200/22: 39,992 / 34,426 / 18,966 / 18,271 | none |

`compress-empty` has a single 3-byte seed and matches only the three real shapes (63 execs, 7 matches): nothing more to mutate.
The MDF4 VLSD/SD listing, the ODX DTC tables and the other round 14 handlers produced no `hang`, `crash`, `memory`, `budget`,
`path` or `untyped` finding. Mach-O, wasm and COFF trailing extents are engine paths, not handlers, so `bench.fuzzall` cannot
drive them; they are covered by the determinism sweep below and by the engine lane's own tests.

## 2. Determinism sweep (new: `bench/fuzzall/determinism.py`)

Every sample is scanned twice, each in its own process and work directory; the digest covers every field of every tree node
(id, path, kind, parent, size, sha256, fmt, link target, mode, root, rel, extracted, meta) and the engine's errors and limits.
* 148 fuzz seeds under `tests/fixtures/hard/seeds` (gz seeds decompressed first): 147 stable, 1 stopped by a limit, identical both times.
* 72 files of `tests/fixtures/{cod14,eng14,hard}`: 66 stable, 6 limit, all identical across both runs.
No nondeterministic handler found.

## 3. Differential against bsdtar 3.7.2 (libarchive), 7-Zip 23.01 and unblob 26.x (WSL `binsbom`), 41 lane-14 fixtures

`bench/fuzzall/ref_run.py` gained a `bsdtar` tool and `diff.py report` a column for it. Samples: the cod14 and eng14 fixtures
(tar, GNU and PAX sparse tars, cpio crc and odc, rpm x5, deb x2, ar, zip, gzip/bzip2/xz/lzip/lz4/lzo/zstd/compress streams,
Mach-O, COFF, wasm), the hard sparse tars, `eng3/sample.tar`, a cp866 odc cpio and a PPMd zip.

bsdtar: 0 gaps on tar (3), cpio (2), rpm (5), deb (2), ar (4), zip (2). Gaps of the others, each looked at:
* unblob on concatenated lz4 (legacy and skippable frames), lzip and zstd: it writes one file per member (12,000 and 3,000 bytes);
  firmbom joins them into one stream (15,000 bytes), as `lz4 -d`/`gzip -d` do. Same bytes, different split.
* unblob on `.Z`: 11,997 bytes where 7-Zip and firmbom give 12,000 (unblob drops the last three bytes).
* unblob on `.a` and Mach-O objects: carves each object into `macho` plus an `.unknown` tail; firmbom keeps the whole object.
* 7-Zip on the PAX 1.0 sparse tar: writes the raw `GNUSparseFile` data with its map; bsdtar and firmbom expand it.
* 7-Zip on Mach-O and COFF: lists sections and the fat slices as files; not archive members.
No gap in firmbom, no sample opened by a reference and left closed.

## 4. Defects found and fixed (each measured before and after)

* **Zip method 98 (PPMd var. I) ran without any time check.** `cod_zipmethods.decode` called `ppmd8.decode_zip` without the
  `tick` argument, so a member of up to 8 MiB (the pure Python decoder runs at 10 to 17 KB/s) could not be stopped by the
  container work allowance. A 3 MB PPMd member with `container_timeout_s=5` ran 41 s and extracted nothing; now 7.4 s
  (the same member: the limit message names the allowance). `member`/`decode` take `tick`, `archives.py` passes `ctx.check`,
  and an engine `LimitExceeded` raised inside a decoder is no longer turned into "damaged member".
  Test: `test_ppmd_member_stops_at_the_time_limit`.
* **Overlapping zip entries (the "overlapping files" bomb).** 2,000 central-directory entries pointing at the same 50 KB
  deflate member produced 250 MiB of output and 77 s before the ratio guard ended it. `cod_zipmethods.overlapping` finds
  entries whose local header starts inside an earlier entry's lower-bound extent (30 bytes + name + compressed size); the zip
  handler skips them with a warning. Same input: 1 member, 50 MiB, no limit hit. An honest archive never overlaps (tested).
  Test: `test_overlapping_entries_are_read_once`, `test_overlapping_detection_ignores_an_honest_archive`.

## 5. Bomb review, not defects

zip64 (hand-built, `D:\firmbom-work\u15\dl\harden\z64`): stored member claiming 2^62 bytes (2.7 s, 0 output), a zip64 end record
claiming 2^40 entries (1 s), a deflate bomb with a zip64 size of 2^60 (1.2 s, refused by the ratio guard), 60,000 empty entries
(36 s with `tracemalloc`, 60,001 nodes, 62 MiB), a zip64 data descriptor without a central directory (typed `NotThisFormat`),
a 50 MiB honest deflate member (14 s under `tracemalloc`). Nothing unbounded besides the two defects above.
`--base`: `find_base` hashes at most 64 candidates whatever the directory holds, and a base file smaller than the claimed
partition size is skipped; a hash-matching base does not widen the delta operation bounds of round 14 (an extent past the base
reads zeros). Tests: `test_base_directory_of_thousands_of_files_hashes_only_a_few`, `test_base_hash_matches_but_source_extent_lies_past_its_end_gives_zeros_not_work`.
A first 105 MiB peak seen on a 60-byte zip is the first-scan import of handler modules (`eng13_bspatch` builds a 64 KiB constant), not zip code.

## 6. Not done

* Mach-O, wasm, COFF and `ar` trailing-extent chains are not driven by `bench.fuzzall` (engine paths); only the determinism sweep touched them.
* RAR 4 and PPMd7 (7z, RAR) were not re-reviewed; both already pass a tick.
* No second reader runs in WSL for MDF4/BLF/DBC; the round 13 readbacks stand.
