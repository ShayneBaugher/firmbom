# Lane notes: engine4 (sibling files, member-set hooks, zip64 measure, OSTree static deltas)

Branch `u4/engine`. Scope: `engine.py`, `base.py` (attribute declarations only), `handlers/eng4_*`, `arc_ostree.py`, `archives.py`,
`boot.py`, `eng3_*`, `tests/test_eng4_*`, `tests/fixtures/eng4/*`, this file. Input: `PLAN-ROUND4.md`, the "needs outside this lane" lists of
`engine3.md`, `fs3.md` and `android3.md`.

## 1. Sibling-file hook

Two engine entry points, both generic:

* **Input file with siblings on disk.** `Handler.sibling_pattern` (new attribute, `base.py`): a function of the input's file name that
  returns a regular expression (full match, case-insensitive) for the names of the files beside it that belong to its set, or `None`.
  `Engine._siblings` lists the input's own directory (never above or below it), keeps plain files only (no symlink, no reparse point),
  at most 200,000 directory entries looked at and 4,096 names kept, sorted, and puts the names in `match.info["siblings"]`. Only the scan
  input (a node with no parent) gets siblings: a member of a container has no directory on disk. A handler joins the names to
  `src.parent` itself, so a name from the engine is never a path.
* **Members of a container** (a scanned directory, a zip, an update package). `Engine._sibling_entries` already called
  `arc_split.join_entries` and `arc_ostree.checkout_entries`; it now calls `fs3_ewf_set.join_entries` and
  `eng4_sparseset.join_entries` too. A failure of one set reader is recorded on the node and the others still run.

| set | where | state |
|---|---|---|
| `X_sparsechunk.0 ... .N` (fastboot, Qualcomm packages) beside the input | `android-sparse-set` (`eng4_sparseset.py`, priority 71, falls back to `android-sparse-image`) | **opened**: parts joined to `<name>.raw` |
| the same, as members | `eng4_sparseset.join_entries` | **opened**: joined member beside the parts, `joined_from`, `split_kind: sparse` |
| `rawprogram*.xml` + the files it names, beside the input | `qcom-flash-set` (`eng4_rawprogram.py`, priority 31, above `qcom-flash-xml`) | **opened**: programs/patches tables as before, plus the named files as members; the sparse parts of one label joined to `<label>.raw`; files named but absent listed in `qcom_flash_missing` |
| the same, as members | `eng4_rawprogram.sparse_groups` (used by `join_entries`) | **opened**: a label cut into two or more `sparse="true"` files joined, `named_by: rawprogram` |
| EWF `.E01/.E02..` as members of another container | `fs3_ewf_set.join_entries` (hook only: the module is the fs lane's) | **opened**: verified on the three real ewfacquire segments of `fixtures/fs3` in a zip and in a scanned directory |
| `.001/.002`, `.z01`, `.part-aa`, split tar/zip/7z | `arc_split` (already there: reads the directory itself from the input path, and has the member hook) | unchanged; not moved to `sibling_pattern` (module outside this lane) |
| `.part1.rar`, `.r00` volumes | `rar.py` follows volumes on disk from the first volume | unchanged; **as members of a container the volumes are not followed** (the handler needs real file names; `rar.py` is outside this lane) |

Sparse join rules (`eng4_sparseset.py`): every part is a sparse image with the same block size and the same block count; the parts are
numbered without a gap from 0 or 1; no two data ranges (RAW or FILL) cover one block; every RAW chunk lies in its file; filler stays
inside the bound `and_sparse` uses. A set that fails is not joined and the reason is a warning (`part 1 is missing`, `... covers ...`);
the input is then expanded alone as before. CRC32 chunks of a part are dropped (they cover that part's expansion) and counted. The
empty tail after the last data range is not written (as in `and_sparse`); `blocks` against `blocks_written` in `sparse_set` metadata
shows it, which is also how a set whose last part is absent shows: the numbering cannot tell.

Verified on independent data: three parts made by `simg2simg` (Debian `android-sdk-libsparse-utils`); `simg2img` read the three to the
source image and the join gives the same bytes (SHA-256 in the test). Parts that disagree, overlap, are truncated, carry random header
words (150 seeded rounds), a symlink and a file in another directory as would-be siblings, a non-sparse file with a part's name, and a
`rawprogram` naming `../outside.bin`: all refused or ignored.

Not verified on a real sample: a vendor package (`rawprogram` + `system_N.img`); the assumption that the sparse files of one label are
slices of one image (as `simg2simg` makes them) is the one `fastboot` uses, but no vendor package was available.

## 2. EWF member sets

Hook added (above). `tests/test_eng4_hooks.py`: segments in a zip (stored), in a scanned directory, and a broken set (E02 missing) that
leaves a warning and the rest of the archive.

## 3. Loose ends from round 3

* **`Zip.measure` for zip64 archives behind a header** (`archives.py`): an end record with 0xFFFFFFFF or 0xFFFF fields is accepted when the
  zip64 locator 20 bytes before names a zip64 end record that follows the same rule (directory ends where the record begins, entry
  counts agree, one disk), counted from the archive start or, as `zip -A` writes, from the file start with the first entry naming this
  start. The unblob `colors_garbage` archive behind 1,024 / 100 / 5,000 / 512 bytes measures to 457 bytes and opens as one archive with
  a tail after it; locator off by 4, cut archive, directory size +1 are refused (`test_eng4_zip64.py`).
* **TRX**: one reader. `boot.py`'s `Trx` is deleted; `eng3_vendor.py`'s handler is renamed `trx` (it was `trx-crc`; the bench manifest and
  `test_review_defects` use `trx`) and keeps both CRC-32 conventions. Difference: a TRX whose offsets are all zero (no partitions) is no
  longer accepted.
* **`Handler` declarations** (`base.py`): `zero_probe`, `appended`, `blind`, `blind_size`, `blind_entropy`, `blind_suffixes`,
  `sibling_pattern` with their defaults (the engine still reads them with `getattr`).
* `handlers/_lzfse.py` `bvx1` header size 772: not touched (outside the scope in `BRANCHES.md`); still open.

## 4. OSTree static deltas (`arc_ostree.py`)

Named, not applied. Layout from libostree's `ostree-repo-static-delta-private.h` and `docs/formats.md`, confirmed on `ostree` 2024.5
output: `deltas/<from[:2]>/<from[2:]>-<to>/superblock` with numbered part files (names in modified base64 of the 32-byte checksums), and
`deltas/<to[:2]>/<to[2:]>/` for a delta from nothing. The superblock `(a{sv}tayay<commit>aya(uayttay)a(yaytt))` is parsed (GVariant
framing: the 6 offsets at its end, 8-byte alignment of the timestamp, the commit and the arrays). Checked: directory names equal the
superblock's from and to; the commit's SHA-256 equals `to`; every part exists with the stated size and SHA-256 (hashed up to 256 MiB).
Output: a warning per delta on the container node ("static delta fe79da69f7ce -> c28fac04c470 in repo/deltas/...: needs base commit
fe79da69f7ce (present in this repository)/(not in this repository); 1 part(s), 7 object(s); the delta is not applied"), and one member
`<repo>-static-deltas.json` (from, to, whether the base commit is in the repository, parts, sizes, object counts, problems, status).
A superblock that cannot be read (cut, flipped, signed `OSTSGNDT`, garbage) leaves the delta named from its directory with the reason.
Why not applied: the part payload is libostree's own bytecode (its format document calls it an implementation detail), applying it
needs the base commit's file objects, and the result would be the same files a commit checkout already gives. Not done: reading the
objects out of a delta from nothing; signed superblocks beyond naming them.
Fixture: `tests/fixtures/eng4/ostree_deltas.zip` (README there); `test_eng4_ostree_delta.py` (13 tests).

## 5. Bound and measure

The cost of the new work is in the parent process only: the three added member hooks run once per container attach (a name filter
first: `sparsechunk`/`rawprogram` names, `deltas/` paths, an EWF `.E01`-shaped name), and `Engine._siblings` once for the scan input
and only for a handler that declares a pattern.

Measured on the 13 closed-source bench inputs (`bench/closed-source/corpus.json`; extraction only, isolated workers as in a scan, one run of
the base `d06307d2` source and one of this branch, `D:\firmbom-work\u4\dl\engine\timing.py`; the machine was shared with other scans, so
wall times are not comparable and the parent process's CPU seconds, where all the new work runs, are what is compared):

| | base | branch |
|---|---|---|
| parent-process CPU, 13 inputs | 114.0 s | 111.7 s (-2.1 %: noise; per input -17 % to +20 %, the large ones within +-5 %) |
| time inside `_sibling_entries` (all hooks) | 0.46 s | 0.75 s (+0.3 s, +0.26 % of the parent CPU, less of the total with the workers) |
| nodes produced | identical on all 13 | identical on all 13 |

The budget is +3 % of CPU: met. The hooks fire only on names that can belong to a set, so the cost is the name filter per member.

## Verification

Tests (all pass, no WSL needed): `test_eng4_sparseset.py` 18, `test_eng4_hooks.py` 4, `test_eng4_zip64.py` 7,
`test_eng4_ostree_delta.py` 13 (42 in all); with `test_arc_split`, `test_fs3_ewf_set`, `test_eng3_vendor`, `test_partitions_boot`,
`test_size_ratchet`, `test_architecture` green. One failure in `test_review_defects.py::test_uefi_lzma_dictionary_is_bounded_by_its_output`
is the test itself: `lzma.compress` with a 1 GiB dictionary raises MemoryError on this shared machine (not related to this lane).

Fuzz (`python -m bench fuzz <handler> --seed 1 --out D:\firmbom-work\u4\dl\engine\fuzz`): `trx` 40 s, 3,769 executions, 628 matched, no
finding. `android-sparse-set` and `qcom-flash-set` cannot be fuzzed by that tool: their probes accept only a file with a part or
`rawprogram` name and the tool runs inputs under its own file names (60 s, 68,375 executions, 0 matched, 0 seeds). Their join logic is
exercised instead by the seeded damage test (150 rounds of bit flips, cuts and header words over a three-part set: only `JoinError`
or a correctly sized image), the hostile cases above, and, for the fall-back path, `and_sparse`'s own fuzz in the harden lane.

## Needs outside this lane

* `handlers/arc_split.py` and `handlers/disk_ewf.py` could declare `sibling_pattern` and read `match.info["siblings"]` instead of listing the
  directory themselves (they follow links today; the engine's list does not).
* `handlers/rar.py`: RAR volumes that are members of a container are not followed.
* `handlers/_lzfse.py`: `bvx1` header 772 bytes.
* `docs/FORMATS.md`: fold section 1 and 4.
