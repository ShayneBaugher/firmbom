# Lane notes: harden, round 12 (fuzz, differential and bomb review over the round 11 additions)

Branch `u12/harden`. Scope: `src/firmbom/extract/*`, `bench/fuzzall/*`, `bench/fuzz.py`, `tests/test_hard_*`, `tests/fixtures/hard/*`.
Run outputs: `D:\firmbom-work\u12\dl\harden` (`fz1-*`, `fz2-*`, `fz3`, `mut12`, `diffs`, `diff-*`, `sz`).
Tests: `tests/test_hard_round12.py` (47 cases, about 2.5 minutes), fixtures and seeds as listed in `tests/fixtures/hard/README.md`.

## 1. Fuzz (`python -m bench.fuzzall`, hang limit 10 s, loaded machine)

Seeds added (`tests/fixtures/hard/seeds/<handler>/`, accepted at offset 0 by `test_hard_seeds.py`): `chm/0`, `7z/0..2`, `zstd/0..2`
(patch-from frames), `uimage/0,1` (header only, and 400 bytes of payload), `btrfs-device-set/0,1` (envelopes of the round 11 images cut to
fit the fuzzer's 2 MiB input cap). Without them `chm`, `zstd` (patch frames), `uimage` and `btrfs-device-set` ran from fixtures
that do not hold these shapes. The ArduPilot handlers carry their own `fuzz_seeds` (one APJ, one ABIN).

| handler | runs (seconds, seed: execs) | findings |
|---|---|---|
| ardupilot-apj | 120/1: 4,368; 200/2: 6,846 | 1 `hang` (replays in 0.00 s: a Windows `mkdir` stall inside the fuzzer's `_fresh_dir`; load, not a bug) |
| ardupilot-abin | 120/1: 6,846 | none |
| uimage | 120/1: 23,877; 200/2: 23,877 | none |
| uimage-empty | 120/1: 5,213 | none |
| chm | 120/1: 232; 200/2: 258; 150/3: 296 (none) | the 2 `hang`s are the unmodified seed and replay in 0.14 s; the decoder is pure Python, about 0.8 s per exec, so the campaigns are shallow (the in-process mutation in `test_hard_round12.py` and section 3 make up for it) |
| zstd (patch frames) | 120/1: 12,001; 200/2: 28,381; 150/3: 29,592 | one `hang` in round 1 (301-byte input; replay 0.01 s, load) |
| 7z | 120/1: 5,280; 200/2: 5,502; 150/3: 5,540 | two `hang`s in rounds 1 and 2 (116 and 348 bytes; replay 0.00 and 0.02 s, load) |
| btrfs-device-set | 120/1: 3,560; 200/2: 8,547; 150/3: 11,548 | two `hang`s that are the unmodified 2 MB seed (replay: `NotThisFormat`, 0.00 s) |

Every `hang` was replayed alone with `bench/fuzzall/replay.py` before it was called anything; all were machine load (the traceback of each
ends in the fuzzer's own directory set-up). No `untyped`, `crash`, `memory`, `budget` or `path` finding. Note for the reader of the btrfs
rows: the seeds are heads of the real devices, so the reader stops early with a typed "outside the image" error; deeper paths are covered by
the mutation run in section 4.

## 2. Defects found and fixed

* **zstd patch-from probe: 200 copies of a 520-byte frame whose window descriptor says 128 MiB took 326 s to scan (100 KB file).**
  `zstd_patch.needs_reference` built a zero reference as long as the window (`bytes(window)`, a `ZstdCompressionDict`) for every probe,
  0.1 s each, and the engine carves at every copy and then carves the carved copies again, so the probe count grows with the square of the
  copies (20 copies: 201 probes, 28 s of 28 in the probe). The reference is now built once (`functools.lru_cache(maxsize=1)` on the window
  size; at most one such buffer, twice the window, per process). 20 copies: 1.2 s; the test with 60 copies ends in seconds (it took 88 s
  before). `test_many_patch_frames_with_a_128_mib_window_are_probed_in_time`. Output of the probe is unchanged (same bytes, same dictionary).
* **7z staged decoder (round 11: filter after the compressor): a stage could produce any amount past its stated size.** The pieces of the
  first coder were all kept (`parts`), and the later coders were joined whole, with no check against the sizes the header states, so a 246-byte
  bzip2 stream (300 MB of zeros) behind a header that states 100 bytes was decoded in full (300 MB kept twice; 1.5 GiB worker limit reached for
  3 GB). Now each stage stops when it has produced more than its stated size plus 64 bytes (`STAGE_SLACK`), raising `_Bad` ("a coder
  produced more than its stated size"), and its output is cut to the stated size. `_decode_folder` also refuses a folder whose *intermediate*
  sizes exceed the container budget (before: only the final size was checked). Tests: `test_7z_stage_that_inflates_past_its_stated_size_is_stopped`
  (both chain orders; before the fix the same scan took 88 s under the 40 s limit and kept the whole 300 MB), `test_7z_intermediate_size_over_the_budget_is_a_limit`.
* **Regression caught by the differential, in the fix above.** The first version raised at exactly the stated size; an LZMA1 stream without an end
  marker (`7z a -m0=LZMA -m1=BCJ`) decodes one byte past it, so 3 of 24 archives of the codec lane's reversed-chain set (`rev1`, `rev3`,
  `rev7`) opened empty. The slack and the cut-to-size fix it; `test_7z_lzma1_stream_that_decodes_a_few_bytes_past_its_size_still_opens`
  holds the 63 KB archive and the SHA-256 of 7-Zip's member.

## 3. Bomb and mutation review of the round 11 handlers (`tests/test_hard_round12.py`)

| handler | verdict |
|---|---|
| chm | directory reads are bounded (1 M entries, 1 M chunks, names 4 KiB; the reset table `n` is bounded by the table's own length; the decoded section is checked against `file_room` before the decoder starts and `ctx.check` runs in the decoder). A directory of 270 extra entries that all name the 221 KB `big.txt` of a 50 KB file lists 60 MB (1,200:1) in 2.8 s: legal under the engine's ratio policy (as for ext, FAT, ISO), recorded, not changed. Reset-table `usize` of 1 MiB, 2^40, 2^63-1, 2^64-1: refused fast. 16 header words set to absurd values, 12 cuts, a noise tail, 20 flipped bytes in the LZX stream: no crash, longest 4 s |
| zstd patch-from | fixed above. A 128 MiB window frame beside sixteen 24 MiB files ends in 9 s (at most 16 tries, a file is read once per try); a window over the decoder limit (2^41 claimed) is not probed. Output of a reference decode is capped by `file_room` |
| 7z filter-after-compressor | fixed above |
| ardupilot-apj / abin | an APJ whose zlib stream inflates to 1 GiB with `image_size` 4096: `decompress(.., want + 1)` stops at the cap (8 s, nothing emitted); `image_size` 256 MiB with a 64-byte stream, odd field types (bool, float, string, negative sizes, bad base64 in `extf_image`), 100,000 nested JSON brackets (typed), ABIN with a 5,000-byte header line, a wrong MD5: all typed, nothing emitted |
| uimage empty | header-only images of 14 image types open empty; size/CRC combinations that do not hold (size 0 with a CRC, a size the file lacks) are typed; a multi image whose size table lists 5,000 empty members ends in time |
| btrfs-device-set | envelope with count 0xFFFFFFFF, lengths 2^63, all-zero lengths, 64 parts of zero length, cut at 15, 16 bytes and half: typed. 28 in-process mutants of the two committed envelopes and 70 child-process mutants of the full devices (below): none crashes or runs over 30 s |
| eng11 carve skip (`salvage/runs.py`) | not a bomb: a 16 MiB buffer with runs of 3 identical blocks in every 4 (1,000 spans), alternating-byte runs, and a 1-in-3 random mix scan in 4.2-4.4 s, the same as pure random data; each span is searched in full, so the cost never exceeds the whole-window search |

Mutation of the btrfs set reader on the real devices (`D:\firmbom-work\u12\dl\harden\s\mut12.py`; one child process per mutant, 1 to 16 overwrites
of 8 bytes on non-zero 4 KiB pages: `0xFF..`, `0x7F..`, zero, `0x80000000`, or one random byte; 180 s timeout): `pair` (the two RAID1 devices cut at
64 MiB + 4 KiB, a 128 MiB envelope) 30 mutants, `single` (the 20 MiB device) 40 mutants: **0 crashes, 0 hangs, 0 over 30 s, no engine error**.

## 4. Differential against 7-Zip 23.01 and unblob 26.11.26 (WSL `binsbom`; 26 samples)

Samples: the 9 `cod11/sevenzip` fixtures, the codec lane's 15 reversed-chain and standard archives (`D:\firmbom-work\u11\dl\codec\sz`), `small.chm`
and the 155 KB `proj.chm` (`bench.fuzzall.diff`, `ref_run.py`, content hashes). After the fix of section 2: **7-Zip: 0 gaps in 24 7z and 2 CHM files.**
unblob: 15 of 24 7z "gaps", all of one kind: unblob's ELF chunker carves `b.bin` (a 142,312-byte ELF with a second 39,384-byte ELF appended)
into two `carved.elf` files; firmbom opens the archive, extracts `b.bin` with the same hash as 7-Zip and unblob's own `b.bin`, names it `elf` and
does not look at the appended ELF. unblob reads neither CHM. Not changed: ELF is a named leaf, and carving inside a named executable is the
engine's design (see "For the coordinator").
Not diffed: patch-from frames (no reference tool opens them: the zstd CLI itself was the reference in round 11), APJ/ABIN (no second tool), the btrfs
sets (neither tool reads a multi-device set, and mounts are not allowed here).

## For the coordinator / not done

* **ELF followed by an appended ELF:** firmbom names the whole file `elf` and the 39 KB tail is not reported (unblob carves it). Outside this lane
  (engine policy for named executables); the reproducer is `b.bin` in `D:\firmbom-work\u11\dl\codec\sz`.
* The CHM LZX decoder is about 0.8 s for a 50 KB file, so a coverage-guided campaign gets about 250 inputs in 200 s. Not changed.
* The ratio policy lets one CHM, BFS, ext or FAT volume list the same range many times (1,000:1 or more), as in earlier rounds.
* No change outside scope. The `zstd_patch.py` and `sevenzip.py` edits touch files the codec lane also owns (`codecs/*`, `handlers/sevenzip.py`):
  the hunks are `_zero_reference` / `needs_reference`, and `_staged_decoder`, `_decode_folder` (one condition).
