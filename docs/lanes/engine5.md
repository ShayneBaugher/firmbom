# Lane notes: engine5 (RAR volume sets, sibling hook, UEFI module facts, Handler attributes)

Branch `u5/engine`. Scope: `engine.py`, `base.py`, `salvage/*`, `handlers/eng5_*`, `rar.py`, `arc_split.py`, `disk_ewf.py`,
`tests/test_eng5_*`, `tests/fixtures/eng5/*`, this file. Input: `PLAN-ROUND5.md`, the "needs outside this lane" list of `engine4.md`.

## 1. RAR volumes that are members of a container (`eng5_rarset.py`, `rar.py`)

Problem (engine4): `rar.py` follows `X.part2.rar` / `X.r00` by file name beside the first volume on disk. A container's members
(a vendor release zip, a scanned directory) have no names on disk, so the first volume alone reported "the next volume is
missing" and nothing in the later volumes was read.

* **Name rule as a pure function** (`rar.volume_name(name, step, present)`): the old `_volume_neighbour` logic, unchanged
  (`.partN.rar` keeping its zero padding, `.rar` -> `.r00` -> `.r99` -> `.s00`, and backwards), but over names and a
  `present(name)` predicate. The disk, the engine's sibling list and the members of a container all use it.
* **Member hook** (`eng5_rarset.join_entries`, called from `Engine._sibling_entries` with the other set readers): among a
  directory's members, a first volume (no earlier volume by name, a later one present, not a `.rNN` whose `.rar` is absent, not a
  `.partN` with N > 1) starts a chain; the chain follows the headers as the handler does (`more` flag of the end block, or the last
  file `split_after`) and stops at the first absent name or a file without a RAR signature. A chain of two or more volumes is written
  as one member `X.rarset`: `FBRARSET`, u32 version, u32 count, count u64 lengths, the volumes byte for byte. The volumes stay as
  members and are marked `set_member_of`; the engine names them (`opened_through`) and does not open them one by one (that would
  report the other volumes missing from each).
* **Handler `rar-volume-set`** (priority 70, not carvable, subclass of `Rar`): probes the envelope strictly (lengths must add up to
  the file size exactly, each volume starts with a RAR signature, count 1..4096), parses every volume at its offset in the one
  file (`parse_volume(f, path, base, end)` already took a base and an end) and runs the ordinary `Rar.extract_volumes`: split
  files across volumes, solid chains, CRC32 and BLAKE2sp checks and the reports for encrypted or undecodable entries are the same
  code as for volumes on disk. The external `unrar`/`7z` fallback is off for a set (it needs a real file).
* A chain that stops early (a volume absent) is joined as far as it goes; the entries that continue into the missing volume
  are reported by the ordinary logic ("continues into a volume that is not present"). A single volume is never wrapped.
* The envelope is firmbom's own, not a format anyone writes. A hostile file that carries it can only point at offsets inside
  itself.

Verified on independent data: real RAR5 volume sets made by RAR 7.00 (`rar a -ma5 -v9k`, solid and not solid, four volumes each,
a file crossing volume boundaries): extracted file hashes equal `sha256sum` of the source files, both when the volumes are members
of a zip or of a scanned directory and when the first volume is scanned on disk; `rar t` agrees on every volume (fixtures
`tests/fixtures/eng5`, README). The libarchive real RAR3 volume set (`tests/fixtures/rar`) gives the same file as a member set
(zip) as on disk, also under old-style names renamed to `.rar .r00 .r01`. Hostile: a lone volume, a gap in the numbering, files
with volume names that are not RAR, a missing volume, 200 seeded damage rounds over the envelope (probe + extract), fuzz
(`bench fuzz rar-volume-set`, 80 s, 941 executions, 81 matched, no finding; the first run with no seed matched nothing, so the
envelope is committed as a fixture seed).

Not verified on a real sample: RAR 4.x volumes made by WinRAR itself in a container (RAR 7 cannot write RAR 4 and writes no
`.r00` names for RAR5; the RAR3 volumes of the libarchive set stand in), RAR 1.5-2.x volumes, and volumes whose set has an
encrypted header (the set opens, and the existing encrypted-header report applies).

## 2. Sibling hook for arc_split, EWF and RAR on disk

`arc_split.ArcSplit`, `disk_ewf.Ewf` and `rar.Rar` declare `sibling_pattern` (a function of the input's file name returning a
regular expression for the files that can belong to its set; none for a name that cannot begin a set). The engine lists only the
input's own directory, plain files only (no symbolic link, no reparse point), at most 4,096 names, and passes the names in
`match.info["siblings"]`; the handlers use that list instead of `os.scandir` / `Path.exists` / `is_file`. Consequences: a link in the
directory is never read as a part (it used to be followed by `Ewf._later_segments` and `Rar._volume_neighbour`), and what is read
is what the engine listed. `arc_split`'s probe still looks at the directory once to decide that a part set exists (a probe has no
engine information); its join uses the list. Rar now declares `uses_source_name` (its result depends on the names beside it; the
engine's extraction cache is keyed by name for such handlers). Without a list (a member of a container, a call outside the engine)
all three fall back to the old disk behaviour, so existing callers and tests are unchanged.

Symbolic-link tests (`test_eng5_siblings.py`) are skipped on this Windows account (no privilege to create links); the logic
they cover is a name filter in `Engine._siblings` that `test_eng4_sparseset.py` also exercises. **Not run with a real link here.**

## 3. UEFI module identification facts (`eng5_pefacts.py`)

`Engine._attach` calls `_module_facts` for the members of a container that carry `uefi_guid` and end in `.efi` or `.te`
(the FFS members `handlers/uefi.py` emits), and stores `meta["pe_module"]`: `format` (pe32, pe32+, te), `machine`, `subsystem`,
`module_type` (UEFI application, boot-service driver, runtime driver, ROM, SAL runtime driver), `entry_rva`, `image_base`,
`image_size`, `timestamp`, `dll`, `sections` (at most 16), `signed` (an Authenticode table), and from the debug directory
`pdb` with `pdb_guid`/`pdb_age` (CodeView `RSDS`) or `pdb_signature`/`pdb_age` (the `NB10` record EDK II's GenFw writes for
AArch64 and ARM). Bounded header reads only; a damaged image gives no facts and no error; one result per distinct image.
Naming a module from this (EDK II package, vendor) stays in `analyze/detectors/uefi_modules.py`, which already reads the same
debug paths; these are the extraction-side facts it can use instead of re-parsing.

Verified on independent data: Ubuntu 24.04 `ovmf` 2024.02 (`OVMF.fd`, `OVMF_CODE_4M.fd`: 127 PE32+ x64 modules) and
`qemu-efi-aarch64` 2024.02 (`QEMU_EFI.fd`: 99 PE modules and 10 TE modules). For every PE module the facts equal `pefile` 2024.8.26
(entry point, image base, image size, subsystem, time stamp, section names, debug path). The x64 release images carry no debug path
(0 of 127), the AArch64 ones do (all 99 PE and the TEs). Counts: 2 applications, 115 boot-service drivers, 10 runtime drivers (x64);
2, 89, 8 and 10 TE (AArch64).

**Bug found outside this lane (`handlers/real4_te.py`, rebuild of a PE from a TE):** section data of a TE is at
`PointerToRawData - (StrippedSize - 40)` (EDK II `PeCoffLib`: `TeStrippedOffset = StrippedSize - sizeof(EFI_TE_IMAGE_HEADER)`),
not `PointerToRawData - StrippedSize`. On the 10 real TE modules of `QEMU_EFI.fd` the rebuilt `image.efi` has its data 40 bytes
early: at the entry point RVA of PeiCore the rebuilt image holds `e0 e7 07 39 ...` where the TE holds `fd 7b bf a9 ...`
(`stp x29, x30, [sp, #-16]!`), and the first base-relocation block of the rebuilt image is garbage while the TE's reads
`page 0x6000, size 192`. `real4_te.py` (`_parse`: `ptr - stripped + rawsize > end - offset`; `rebuild_pe`: `read_at(f, offset +
ptr - stripped, rawsize)`; its docstring) needs `+ TE_HEADER`. Its synthetic fixtures follow the wrong rule, so they must be
rebuilt with it. Left alone: out of scope. The `pe_module` facts here use the right offset.

## 4. `Handler` attributes

`zero_probe`, `appended`, `blind`, `blind_size`, `blind_entropy`, `blind_suffixes`, `sibling_pattern` are declared on `Handler`
(engine4); the engine and `salvage/blind.py` / `salvage/zeroprobe.py` now read them directly instead of `getattr(h, name, default)`
(handlers always come from the registry). `salvage/blind.py` loses its unused `DEFAULT_SIZE`. The other class attributes
handlers define (`kind`, `reason`, `HDR`, size caps, ...) are private to their classes and are not part of the contract.

## 5. CPU

The new work in the parent process: the RAR member hook runs once per container attach behind a name filter (names ending `.rar` or
`.rNN`..`.zNN`), `_module_facts` once per attach behind a `uefi_guid` and suffix filter, and `sibling_pattern` costs a name check
for the scanned input (a directory listing only for a name that can begin a set). Measured on the 13 closed-source bench inputs
(`bench/closed-source/corpus.json`; extraction only, isolated workers as in a scan, one run of the base `442e53d0` source and one
of this branch's source, `D:\firmbom-work\u5\dl\engine\timing.py`; the machine was shared with other scans, so the parent
process's CPU seconds are compared):

| | base | branch |
|---|---|---|
| parent-process CPU, 13 inputs | 93.2 s | 88.8 s (-4.7 %: noise; per input -13 % to +7.6 %) |
| nodes produced | identical on all 13 | |

The budget is +3 % of CPU: met (no measurable change; the run order, base first, favours neither). A second run of the base for a
noise estimate was stopped. An earlier pair of runs (two copies of the harness had been started by mistake and wrote the same
files) showed -9.9 %.

## Verification

Tests (WSL not needed at run time): `test_eng5_rarset.py` 13, `test_eng5_siblings.py` 6 (2 skipped: links), `test_eng5_pefacts.py` 6;
with `test_rar`, `test_arc_split`, `test_fs3_ewf_set`, `test_eng4_hooks`, `test_eng4_sparseset`, `test_eng3_blind`, `test_uefi`,
`test_size_ratchet`, `test_architecture` green.

Sources: RAR 5 and RAR 3 layouts as in `rar.py`; Microsoft PE/COFF specification (debug directory, CodeView); UEFI PI
specification volume 1 (TE image); EDK II `BasePeCoffLib` (TE offsets, `NB10` record from `GenFw`).

## Needs outside this lane

* `handlers/real4_te.py`: the 40-byte TE data offset above (and its fixtures).
* `docs/FORMATS.md`: fold sections 1-3.
* `analyze/detectors/uefi_modules.py` may read `meta["pe_module"]["pdb"]` instead of parsing the image again (detection work).
