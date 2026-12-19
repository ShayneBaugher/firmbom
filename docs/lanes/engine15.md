# Round 15, lane u15/engine: `Limits.base_paths`, fat64, stable ext warnings, determinism check

## 1. `--base` is a `Limits` field

`Limits.base_paths: tuple[str, ...]` (`extract/base.py`) holds the `--base` files and directories. `firmbom scan --base`
(`cli/scan.py::_base_paths`, a missing path is still status 2) builds `Limits(base_paths=...)`; `ScanConfig` already
carries `limits`, so no new `ScanConfig` field is needed (`tests/test_scan_config.py` keeps `ScanConfig` and `scan`'s keywords
in step, and `scan` has no `base` keyword). The CLI no longer writes `FIRMBOM_BASE` into the process environment.
Order in `Extractor.__init__`: the `base_paths=` argument (even an empty list), else `Limits.base_paths`, else the
`FIRMBOM_BASE` environment variable (fallback kept for callers that used it). The engine still hands the expanded list to the
handlers named in `salvage.siblings.BASE_HANDLERS` and the handler still accepts a base only on a hash match. Tests:
`tests/test_eng15_base.py` (field, precedence, the command line leaves the environment alone); `test_eng14_base.py` unchanged
and green.

## 2. fat64

`identify.leaf_format` names `0xcafebabf` (the `fat_arch_64` table of `lipo -fat64`, `mach-o/fat.h`) as `macho-fat` when
the architecture count is 1..31. No other format uses this magic. `trailing.OTHER_EXECUTABLES` and `EXTENTS` already keyed on
`macho-fat`, and `trailing_ext._fat_extent` already read the wide table, so a tail behind a fat64 file is now carved
(test: fat64 with one slice + tar). This is the only change to a leaf's `fmt` and applies only to files that were not named
before (they were `unknown`/no executable format). Nothing is named after a leaf.

## 3. ext warnings without an object address

The `ext4` library formats some errors with the `repr` of one of its objects (`<ext4.extent.ExtentHeader object at 0x...>`).
`handlers/fs_a.py::_why(ex)` renders `Type: message` with the ` object at 0x...` part removed, and every ext warning or
`NotThisFormat` text in that handler uses it (journal, library import, superblock, directory, entry, overall failure). The
engine's round-14 `salvage.siblings.stable()` stays as the safety net for the handlers outside this lane's scope
(`fs3_ext.py`, `fs10_extinline.py`, other libraries).

## 4. Determinism check over every fixture

`tests/test_eng15_determinism.py` is a test and a tool. As a test it scans a sample of the fuzz seeds (cso, parallels, qed, vma
directories, where the address nondeterminism showed up) twice and compares node hashes over all fields. As a tool,
`python tests/test_eng15_determinism.py twice OUT.json WORKDIR [ROOT]` scans every fixture file of 4 bytes to 3 MB that is not
a document twice and lists the files whose two hashes differ; `hash` writes one hash per file for before/after comparison.
Results: see "Verified" below.

## 5. PUFFDIFF: not done

A puffin producer is Chromium's `update_engine` `puffin` tool (C++, built with the Chromium tree). `apt-cache` knows no such
package in the `binsbom` distro, and the PyPI name `puffin` is an unrelated package. Building the source is excluded
(no source builds in WSL). PUFFDIFF payload operations therefore stay closed (named, with their reason); no layout guesses.

## Verified

* Byte identity: all 1,324 fixture files of 4 bytes to 3 MB that are not documents were scanned (all node fields hashed,
  `isolate=False`) with the round-14 tree (`4cb8862a`) and with this one: 0 of 1,324 differ.
* Determinism: every one of the 1,324 files scanned twice with this tree: 0 differ (including the four fuzz seeds that
  differed in round 14). Handlers not covered: those that run only in isolated workers (`isolate=False` was used) and files
  over 3 MB.
* Tests: `test_eng15_base.py` (6), `test_eng15_determinism.py` (4), with `test_eng14_base/trailing/named`, `test_architecture`,
  `test_size_ratchet`, `test_scan_config` green. `engine.py` is 1,390 lines (ratchet 1,500).
* Closed-source bench
(767/767): not run, images absent; the coordinator runs it. The only way this lane can change a node on that bench is a
`0xcafebabf` file (now named `macho-fat`) or a `--base` caller.
