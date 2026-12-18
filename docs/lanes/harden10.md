# Lane notes: harden, round 10 (fuzz, differential and bomb review over the round 7 to 9 additions)

Branch `u10/harden`. Scope: `bench/fuzzall/`, `bench/fuzz.py`, `tests/test_hard_*`, `tests/fixtures/hard/`, handler fixes.
Run outputs: `D:\firmbom-work\u10\dl\harden` (`fuzz`, `fuzz2`, `fuzz3`, `mut10*`, `diff10`, bomb scripts).

## 1. Fuzz of the round 9 handlers (`python -m bench.fuzzall`, hang limit 10 s, loaded machine)

Seeds added (`tests/fixtures/hard/seeds/<handler>/`, accepted at offset 0 by `test_hard_seeds.py`; how: `tests/fixtures/hard/README.md`):
`swap` (4 KiB and 64 KiB pages), `arm-zimage` (gzip and xz payload), `iso9660-hybrid` (the round 9 hybrid image), `imgdiff-standalone`
(`r.patch`), `cow-unpack` (three small hand-built COW files: v3 stored, v3 gzip, v2; see below).

| handler | seconds, seed | execs | findings |
|---|---|---|---|
| swap | 120, 1 | 16,723 | none |
| arm-zimage | 120, 1 | 16,756 | none |
| iso9660-hybrid | 120, 1 and 300, 2 | 339 and 3,559 | none (a 27 KB gzip seed, the volume walk is slow) |
| imgdiff-standalone | 120, 1 and 300, 2 | 3,044 and 6,847 | none |
| cow-unpack | 120, 1 | 702 (1 reached extraction) | none, **but blind**: see below |
| cow-unpack (small seeds) | 240, 3 | 19,525 (8,117 reached extraction) | none |

* The first cow-unpack run was nearly blind: the captured seeds were whole 2.2 MB COW files, over the fuzzer's `MAX_INPUT` of 2 MiB,
  so every mutant was cut and rejected by the probe. The committed seeds are small (1 to 16 KB) and the run reaches the extractor.
* `cortexm-image` has no magic and no offset-0 contract; it is covered with the header-word, cut and noise checks of
  `tests/test_hard_round10.py` (both `eng9` fixtures) through the engine.

## 2. Defects found and fixed (all found by building the hostile input, not by the fuzzer)

* **ARXML (round 7): nested packages cost quadratic time and quadratic output.** Every row repeated the whole open-package path
  (`"/".join(path)`) and `_arxml_definitions` searched the whole tag stack at every closing tag (`tag in stack`). A 1.7 MB file
  with 10,000 nested packages made a 100 MB listing in 9 s; a 6.7 MB file with 40,000 levels ran 86 s and produced no listing, and
  3.5 MB of unclosed tags ran 81 s. Now: a per-tag open count replaces the stack search, paths longer than 64 levels keep both ends
  with `...(n)` in the middle, and the listing stops at 64 MiB of text with a warning. Same inputs: 1.5 s, 2.5 s, 2.1 s.
  Tests: `test_arxml_with_40000_nested_packages_is_linear_and_small[nested|unclosed]`, `test_arxml_package_path_keeps_the_ends_of_a_deep_path`.
* **KCD (round 7): nested `Message` elements cost quadratic time.** Each message walked its whole subtree for signals
  (`el.iter()`). 20,000 nested messages (740 KB): 67 s. Now one iterative pass; a signal is listed once, under its innermost message
  (for files that do not nest messages, the output is byte-identical: `test_kcd_signals_stay_under_their_message`). 1.2 s.
  Test: `test_kcd_with_20000_nested_messages_is_linear`. (DTDs and entity declarations were already refused, so no entity bomb.)
* **Android COW (round 9): a small file could list 16 M blocks.** Each v3 replace operation may claim up to 128 blocks from one
  byte of data; `_unpack` listed every claimed block in a dict before decoding anything. A 2.2 MB file with 131,072 such operations
  used the whole 1.5 GiB worker memory (12 s) and ended as "handler memory limit reached", losing the file's own name node's
  detail. Now the list is capped at 4 M blocks (`MAX_CARRIED`) and the count of blocks the operations name at 64 M
  (`MAX_TOUCHED`, because ops can rewrite one block over and over); the cap ends as a typed limit and a loop turn calls `ctx.check()`.
  Tests: `test_cow_operations_claiming_millions_of_blocks_end_with_a_limit`, `..._rewriting_one_block_are_counted`.
* **COW decoders (round 9): brotli had no output bound.** `brotli.decompress` was unbounded, so a few bytes could state gigabytes.
  Now `Decompressor.process(..., output_buffer_limit=n + 1)` and an operation larger than 64 MiB (`MAX_UNIT`; AOSP writes at most
  256 KiB) is refused before any decoder runs. Tests: `test_cow_brotli_bomb_is_stopped_at_the_operation_size`,
  `test_cow_operation_larger_than_any_writer_makes_is_refused`.
* **imgdiff-standalone (round 9): rebuilt images up to the 16 GiB file limit in memory.** A patch that reads no old image can
  state a huge new size from a bzip2 extra block of zeros (a few hundred bytes for gigabytes); the output, the decoded blocks and
  the `bytes()` copy are alive together. Now at most 256 MiB (`MAX_NEW`): over it the patch is named with the existing
  "does not rebuild" warning. Test: `test_imgdiff_standalone_output_is_capped`.

## 3. Hostile-input tests (`tests/test_hard_round10.py`, 60 cases, about 2 minutes)

For swap (two page sizes), zImage (gzip, xz), hybrid ISO, imgdiff (two patches), cortexm-image (two fixtures) and COW v2 and v3:
the unmodified image, header words set to absurd values, cuts at header boundaries, noise behind the first 48 bytes
(`test_hard_round4` helpers). No product defect from those sweeps. Also: zImage gzip and xz payload bombs (200 MiB of zeros) end
at the container budget; 4,000 stream headers in a zImage end in time; a million-chunk imgdiff table is fast.

## 4. Bomb review of the round 7 to 9 handlers (expansion ratio, depth, count, time)

| handler | verdict |
|---|---|
| lzham-lzh0 | `MAX_OUT` 48 MiB, retries only up to 2 MiB; pure Python at 1 to 3 MB/s, so one attempt is at most about 30 s: bounded |
| windows-mam | output claim 256 MiB, input 256 MiB, checked against `file_room`; one codec call with no `ctx.check()` inside (the isolated worker's timeout covers it); not changed |
| arxml, kcd | fixed above |
| bcachefs, zfs-vdev-set, lvm2 thin | mutation runs (section 5) |
| git-pack, git-pack-index, oci-image | round 9 notes; no new finding |
| swap | opened empty, length is the file's own; nothing to expand |
| arm-zimage | decode is streamed to disk against `file_room`; at most 24 candidate streams are tried. Design, not defect: gzip can reach 1,000:1, so a 4 MB zImage of a 4 GiB zero payload is written in full (the ratio guard is 2,000 x the source, 16 GiB file cap); a scan of such an input takes minutes. Left as the global policy. |
| iso9660-hybrid | the ISO reader's own limits |
| cow-unpack, imgdiff-standalone | fixed above |
| cortexm-image | no container, no output |

## 5. Mutation of the bcachefs journal path and the RAID-Z solver

`mut10.py` (in the run directory) mutates the nonzero 4 KiB pages of the fs8 images (1, 4 or 16 overwrites of 8 bytes: `0xFF..`,
`0x7F..`, zero, `0x80000000`, or one random byte), scans each through the engine with the standard checks (90 s limit).
Seed 10, 40 mutants per image, 160 scans in all, **0 findings**. Slowest scan per image (loaded machine): `bcachefs_unclean_a`
25.4 s, `bcachefs_unclean_b` 29.3 s, the five-device RAID-Z3 set 8.5 s, the four-device RAID-Z2 set 6.6 s. The journal images are the
two 128 MiB unclean volumes of fs8 (771 and 516 nonzero pages); the sets are tarred device files as in round 8.

## 6. Differential of the round 9 fixtures against 7-Zip and unblob 26.11.26 (WSL, 17 files)

Samples: swap (2), hybrid ISO, COW (7), imgdiff (3), zImage (2, built by the test builder), eng9 Cortex-M (2).
`python -m bench.fuzzall.diff` (list, fb, ref_run.py, report); no firmbom error, no scan over 8 s (7.3 s the slowest, under load). Gaps, read one by one:

| gap | verdict |
|---|---|
| unblob `.unknown` chunks of two COW files and of `zip.patch`, `img.patch` | raw slices of the input kept by unblob; firmbom names the format (cow files) or the patch |
| 7z "img" (2,082 bytes) from `img.patch` | 7-Zip's bzip2 scan decoded the bsdiff control block inside the patch (rc 2, errors): control triples, not content |
| hybrid ISO, zImage | both tools agree with firmbom (0 gaps; 7-Zip opens the ISO tree, nothing for zImage) |
| COW blocks, imgdiff rebuilds, swap | no reference tool opens these (reference is AOSP's own CowReader / imgpatch, used in round 9) |

## Not done / for the coordinator

* The ZFS RAID-Z and bcachefs journal mutation runs are in-process samples, not coverage-guided; a constructed hostile volume still does not exist.
* `windows-mam` has no `ctx.check()` inside the Xpress-Huffman decoder (`codecs/msxca.py`); it is covered by the worker timeout.
* No change outside scope. The `codecs/cow.py` edit (brotli bound, `MAX_UNIT`) touches a file the codec lane may also edit.
