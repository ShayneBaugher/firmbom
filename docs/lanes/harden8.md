# Lane notes: harden, round 8 (fuzz and differential pass over the round 7 additions)

Branch `u8/harden`. Scope: `bench/fuzzall/`, `bench/fuzz.py`, `tests/test_hard_*`, `tests/fixtures/hard/`, handler fixes.
Outputs of the runs are in `D:\firmbom-work\u8\dl\harden` (`fuzz`, `diff8`, `mut8*`).

## 1. Why round 7's arxml and windows-mam campaigns never finished

Not the handlers. The first `bench.fuzzall` run of a handler builds the seed index (`seedcache.build_index`), and the index
had three faults, all under a loaded machine and a spinning disk:

* every campaign indexed **every registered handler's magic** (632 at present) over corpus G's 75 tuning images (2.9 GB),
  so a new handler paid for all the magics that other new handlers had added since the cache was last filled
  (8 magics were missing from all 75 images when this lane started);
* each (image, magic) pair was a **separate `mmap.find` pass**, so 8 missing magics meant 8 sequential passes over
  each image (page-fault bound: the process showed no I/O counter movement and almost no CPU for 12 minutes);
* the cache file was written **once, after the last image**: a run that was stopped or timed out kept nothing, so the next
  attempt started again from zero.

Fixed (`bench/fuzzall/seedcache.py`, `bench/fuzz.py`): one sequential chunked read per image for all magics still to do
(`_scan`; tests compare with a brute-force search across chunk boundaries); the cache is saved while the scan goes on (at
most every 20 s, and at the end); `select_seeds` passes only the fuzzed handler's own magics, so a new handler costs one
pass for its one to four magics (a handler already indexed costs nothing). `bench.fuzz.g_magic_index` is now the same
cache (the old whole-signature `seed-index.json` is no longer written); the monkeypatch in `driver.py` is gone.
Result: `windows-mam` and `arxml` (and five more handlers) ran 120 s each in this round, the index step taking a few minutes
instead of not finishing. The cache is `D:\firmbom-bench\fuzz\seed-index-v2.json` (shared; keyed by image content).

A second harness fault showed up in the cbfs-payload campaign: on Windows `shutil.rmtree(..., ignore_errors=True)` can leave
the scratch directory behind or lose a race, and the following `mkdir` raised (`FileExistsError`, `FileNotFoundError`),
reported as a `crash` and a `hang`. `driver._fresh_dir` retries and falls back to emptying the directory.

## 2. Fuzz of the round 7 handlers (`bench.fuzzall`, 120 s each, `--seed 1`, hang limit 10 s)

None had a committed seed except the fixtures the fuzzer cuts itself (arxml, windows-mam). Seeds added under
`tests/fixtures/hard/seeds/<handler>/` (how: `tests/fixtures/hard/README.md`; `test_hard_seeds.py` checks each is accepted at
offset 0): `bcachefs` (1 MiB head), `lvm2-pv/thin` (1 MiB head of the thin-pool PV), `zfs-vdev-set` (envelope of the label
heads of a three-disk RAID-Z), `lzham-lzh0` (3 streams), `cbfs-payload` (2 payload headers, 64 KiB).

| handler | execs | finding |
|---|---|---|
| windows-mam | 419 | one `hang`: load (replays alone in 0.9 s, `NotThisFormat`) |
| arxml | 868 | one `hang` inside `shutil.rmtree` (the harness fault above; replay 0.26 s) |
| bcachefs | 752 | one `hang`: load (replay 1.6 s) |
| zfs-vdev-set | 3,717 | one `hang`: load (replay 2.6 s) |
| lvm2-pv (thin seed) | 14,445 | one `hang`: load (replay 0.5 s) |
| lzham-lzh0 | 801 | none |
| cbfs-payload | 8,630 | `memory` x2 (**real, fixed**), one `crash` and one `hang` (the harness fault above) |

Timeouts under load were treated as stalls and replayed alone (`bench/fuzzall/replay.py`); all replay in under 3 s.

* **cbfs-payload MemoryError (fixed).** A 64 KB mutant of a payload whose LZMA segment header claims a ~4 GiB dictionary made
  `real6_cbpayload._decode` fail with `MemoryError`: liblzma reserves the whole dictionary before the first byte. The same
  fault as the round 6 squashfs finding, in three more places. New `codecs/lzmaalone.py` rewrites the 13-byte LZMA-alone
  header's dictionary to the output the caller accepts (rounded to 4 KiB, at most 64 MiB; no match can reach further back than
  the output, so output is byte-identical; tests compare against `lzma` for dictionaries of 64 KiB to 64 MiB). Used by
  `real6_cbpayload` and `mcu_cbfs._lzma` (a CBFS file with an LZMA body had the same exposure); `fs_a`'s squashfs LZMA
  fallback got a 256 MiB `memlimit` (its output size is unknown there). Re-run of cbfs-payload after the fix: 8,637
  executions, no `memory` finding (one load `hang`, replay 0.01 s).
  Tests: `test_lzma_alone_bounded_dictionary_gives_the_same_bytes`, `test_lzma_alone_hostile_dictionary_does_not_reserve_it`,
  `test_cbfs_payload_with_hostile_lzma_header_stays_small` (the header handed to liblzma is checked: its allocation is not
  visible to tracemalloc).

## 3. Hostile-input tests (`tests/test_hard_round8.py`, 28 cases)

The five standard checks of rounds 4 to 7 (unmodified seed, header words set to absurd values, cuts at header boundaries,
duplicate and 14 nested gzip/zip layers, noise behind the first 48 bytes) for bcachefs, zfs-vdev-set, LVM thin (through
`lvm2-pv`), lzham and cbfs-payload, plus the three LZMA cases. No product defect beyond section 2. One exemption in the
noise test: `cbfs-payload`, whose segment header (28 bytes) lies inside the 48 bytes kept.

## 4. Bomb, quine and mutation limits (bcachefs, ZFS sets, thin metadata)

An in-process campaign mutated the full round 7 images (`D:\firmbom-work\u8\dl\harden\mut8.py`, seed 8): 30 mutants each of
`bcachefs_a`, the thin-pool PV and the two-disk `zs` ZFS set (1, 4 or 16 overwrites of 8 bytes: `0xFF..`, `0x7F..`, zero,
`0x80000000`, or one random byte, inside non-empty 4 KiB pages), each scanned through the engine with the standard checks
(`test_hard_round4.check`, 90 s limit): 0 findings. Slowest scans (loaded machine): bcachefs 27 s, thin pool 4.8 s,
ZFS set 4.0 s. The readers' own bounds seen in the source: B-tree depth 8 and a visited-node limit, a visited set for
directory and subvolume cycles, `MAX_DEPTH` for directory nesting, the ratio guard and entry limits through
`ExtractContext`. A hand-built bomb (an inode claiming an absurd size with no extents, a reflink chain) was not made: no
reference tool writes one, and an invented layout would test the invention.

## 5. Differential on the round 7 fixtures (7-Zip and unblob 26.11.26 in WSL, 36 files)

`fs7`, `cod7`, `auto7`, `real6/cbfs-payloads.rom.gz` (`diff8/fx8-*`). The sparse images are 47 KB xz files of 128 MB
volumes, which the default ratio guard stops (typed `limits_hit`, not silent); the comparison was run with
`FB_RATIO_FLOOR=1073741824` (new in `fb_one.py`). No firmbom error, no scan over 10 s. Gaps read one by one:

| gap | verdict |
|---|---|
| 7z rc 2 on `.arxml`, `.lzh`, `.lzraw`, `.mam`, `.pf`, `.bin` | not archives for 7z: nothing to compare |
| unblob `.zstd_extract/zstd.uncompressed` (55 x 64 KiB) and `.unknown` chunks of `bcachefs_d` | the raw zstd frames of the compressed extents and the gaps between them; firmbom reads the files (hashes checked by `test_fs7_bcachefs`) |
| unblob `tpool_tdata.img`, `tpool_tmeta.img`, `lvol0_pmspare.img` of `lvmthin` | the thin pool's internal volumes (data blocks, metadata, spare): not user content; firmbom opens `thin1`, `thin2`, `thinsnap`, `plain`, `plainsnap` and their files |
| unblob `plainsnap.img` (4 MiB) | the raw COW store of a classic snapshot; firmbom writes the snapshot's 8 MiB view (the origin with the changed chunks applied), as the kernel presents it |
| unblob `.unknown` chunks of `cbfs-payloads.rom` | the ROM outside the two payload files |
| ZFS pools, lzham, mam, arxml | no reference tool opens these; nothing to compare |

## Not done / for the coordinator

* The bomb cases of section 4 rest on mutation, not on a constructed hostile volume.
* `lzham-lzh0` is pure Python at 6 to 7 executions per second; 801 executions in 120 s is a thin campaign. A longer run
  (`--seconds 600`) is cheap to start.
* `zfs-vdev-set` was fuzzed as the envelope member (label heads only); the full pool path is covered by the mutation run.
* No change outside scope was needed.
