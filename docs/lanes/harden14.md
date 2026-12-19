# Lane notes: harden, round 14 (fuzz, bomb review and differential over the round 13 additions)

Branch `u14/harden`. Scope: `src/firmbom/extract/*`, `bench/fuzzall/*`, `bench/fuzz.py`, `tests/test_hard_*`, `tests/fixtures/hard/*`.
Run outputs: `D:\firmbom-work\u14\dl\harden` (`fz1`, `fz2`, `fz3`, `diffs`, `ref`). Tests: `tests/test_hard_round14.py` (13 cases, about 1.5 minutes).

## 1. Fuzz (`python -m bench.fuzzall`, hang limit 10 s, loaded machine)

| run | handler | seconds, seed: execs | findings |
|---|---|---|---|
| fz1 | mdf4, kcd, odx-f, dbc, ldf, android-payload, blf | 100/1: 11,432 / 3,722 / 2,376 / 7,826 / 6,848 / 13,631 / 16,913 | none |
| fz1 | pdx | 100/1: 6,493 | one `untyped` (harness, below) |
| fz1 | nordic-dfu | 100/1: 6,836 | one `crash` ("child exit code 1"): the unmodified 6,830-byte seed; replays `ok` in 0.01 s, load |
| fz1 | odx-doc, xar | 0 execs: no seed fitted either | fixed below |
| fz2 | odx-doc (seeds), xar, pdx (real store), kcd (after the fix) | 90/2: 1,576 / 6,800 / 4,087 / 3,661 | one `partial` (odx-doc, a truncated document: fixed below), none else |
| fz3 | odx-doc, xar (committed seeds) | 120/3: 2,125 / 6,800 | none |

Every finding was replayed alone before it was called anything.

* **Harness: handlers that read their members back never ran past the first stage.** The fuzzer's `NullStore` keeps nothing, so
  PDX (its catalogue check opens the stored `index.xml`), OCI, IzPack, RAR (`store.path(...)`) raised `TypeError` on every input that
  got that far; only one deduplicated `untyped` finding showed it. `bench/fuzzall/driver.py` now gives a real `BlobStore` to a handler
  whose module contains `store.path(`. The finding's input scans without error through the engine (0.6 s).
* **Seeds.** `odx-doc` and `xar` had none (0 execs in fz1). Added `tests/fixtures/hard/seeds/odx-doc/{0,1}.bin` (two ODX documents of
  the odxtools example PDX) and `seeds/xar/0.bin` (built with `make_xar`); see the README there.
* **`partial` on `odx-doc`:** a document cut in the middle was opened with fewer items and no warning. It now warns when the text does
  not end with `</ODX>` (`test_odx_document_cut_short_warns`).

## 2. Defects found and fixed (each measured before and after)

* **bsdiff streams were decoded ahead of the consumer (`eng13_bspatch._Stream`).** A 64 KiB input chunk was decoded whole:
  a 337-byte bzip2 diff stream of 400 MiB of zeros held 821 MB at peak (a few KB of stream can name tens of GB). The decoders are now
  asked for what the control entry needs (`max_length` for bzip2; `output_buffer_limit` for Brotli, with a fallback for a Brotli module
  without it). Tests: peak under 64 MiB for a 300 MiB bzip2 and a 200 MiB Brotli diff stream (`tracemalloc`), and a round trip.
* **bsdiff control entries that produce nothing.** 4 M entries `(0, 0, 0)` took 19 s of Python loop (16 M allowed). More than 65,536
  entries with `x == y == 0` now end the patch with a `PatchError`.
* **Delta operations: work was bounded by time only.** `eng13_payloaddelta.apply` now refuses before any work (a) a bsdiff whose new size
  is not the destination's size (a header claiming 2^50 ran to the time limit) and (b) a source extent list far larger than the base and
  the destination (`2 * max(base, destination) + 32 MiB`; an extent of 2^40 blocks wrote a terabyte of zeros to the temp file). Tests with
  hand-built operations.
* **KCD and XAR XML had no depth/size bound.** `auto3_candb.Kcd`, `xar` (TOC and `PackageInfo`/`Distribution` metadata) now go through
  `xmlsafe.parse_bounded`. (ARXML, ODX and DBC/LDF are not parsed with an XML tree: ARXML has no handler here; ODX and PDX use bounded
  regex block scans.) Tests: 30,000-deep KCD and XAR TOC end typed in seconds.
* **JFFS2 typed-candidate walk: bound the work.** The 29 s of the round 13 note for 16 MiB of `85 19 01 e0` came from 4 M candidates, each
  a header test. `_j_nodes` now ends after 65,536 typed candidates in a row that fail their header (256 KiB of such noise; a real volume
  has none), with every node before the noise still found. 16 MiB: under 8 s in the test (under 1 s alone), result equal to the clean volume's.
* **Qualcomm split image join (`real13_mdtset`): a program header could make the join write and hash up to 1 GiB per set.** A
  3 KB set with one segment placed 600 MiB in produced 600 MiB of zero fill; three such sets took 188 s and 1.8 GiB, and a container may
  hold 256 sets. The gap between segments is now bounded per set (the larger of 64 MiB and 16 times the data) and for all sets of a
  container (256 MiB); the set is reported "not joined" with the gap size. The three real images (v3, v6, v7) still join and verify.
* **`bench/fuzzall/ref_run.py`:** unblob 26.x refuses an existing output directory (and `-f` made it skip the sample), and fails with
  `PermissionError` creating directories on a `/mnt/<drive>` mount. It is now given a fresh, not yet existing directory under `/tmp`,
  wiped afterwards. Checked on a tar (2 files) and a 7z.

## 3. Bomb review, not defects

* BLF bus objects, MDF4 (VLSD/SD, DZ blocks), DBC/LDF: nothing found by 100 s runs of 7,000 to 17,000 inputs each; the committed round 13
  tests cover the declared-size cases.
* `and_payload` full operations: `REPLACE_BZ` and `REPLACE_XZ` decode with `decompress(chunk, CHUNK)` and a bound; `ZERO` is a no-op on the
  zero-filled output; the output size of a partition is checked against the budget before the file is truncated to it.
* `apply` in `eng13_payloaddelta`: `MAX_PATCH` (512 MiB) bounds a patch blob read into memory; a source up to 32 MiB is held in memory.

## 4. Differential

PDX (two packages) and the Nordic DFU zip against 7-Zip and unblob (`bench.fuzzall.diff`; `diffs/report.md`): 0 gaps in either tool. For
MDF4, DBC, ODX documents and KCD no second reader runs in WSL; their fixtures carry the readbacks of asammdf, cantools and odxtools
committed in round 13, which this lane did not repeat.

## 5. Not done

* Trailing-container extents for Mach-O, `ar`, WASM and COFF belong to the engine lane this round and were not on this branch; they
  are not fuzzed here.
* The ARXML, ECUC and RAUC verity work of the automotive lane was not on this branch either.
* The mdf4, blf, dbc campaigns are 100 s each; deeper runs and a second seed would find more.

