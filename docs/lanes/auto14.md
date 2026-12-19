# Lane notes: automotive round 14 (branch `u14/auto`)

Extends [auto13](auto13.md), [auto12](auto12.md). Fixtures: `tests/fixtures/auto14/{rauc,mdf,odx}/` (README in each). No vehicle maker is named.

## Survey

| Item | Public spec / sample / reference reader | Round 14 |
|---|---|---|
| RAUC verity bundles: hash tree | `rauc` 1.11.3 (writer, `rauc info`), `veritysetup` present | **done** (`arc_rauc.py`) |
| MDF 4 VLSD (`##SD`) channels | asammdf 8.8.35 writes them | **done** (`auto13_mdf4.py`, `vlsd.txt`) |
| MDF 4.2 `##DV`/`##DI` | asammdf 8.8.35 does not write them | not verified; `DV` already counts as data, `DI` is skipped (unchanged) |
| ODX-D DTC tables | odxtools 11.8 | **done** (`auto2_odx.py`, `dtcs.txt` columns) |
| ODX 2.0, compressed PDX, ODX-F encryption ids | no public samples (only ODX 2.2 odxtools samples) | not done |
| ARXML splits, ECUC/BSW, SOME/IP service interfaces | no `autosar` reader in the WSL venv; the handler already lists these elements and values | not done (no independent reader) |
| LDF edge cases, DBC J1939 attributes | cantools compared on all 90 files in round 13 | not revisited |

## RAUC verity (`arc_rauc.py`)
The CMS content (the manifest, read with the existing `cable_modem._envelope`) carries `verity-hash`, `verity-salt`, `verity-size` in
`[bundle]`. The tree is recomputed over `payload - verity-size` bytes (sha256, 4 KiB data and hash blocks, salt prepended, levels stored
top first, via `and_avb.hashtree`). Result in `rauc_verity` (`root_hash`, `salt`, `tree_bytes`, `hash_tree`): `verified` (root hash
equals the manifest and the stored tree equals the recomputed one), `root hash differs from the manifest`, `root hash matches; stored tree
differs`, `layout inconsistent ...`, `manifest values unreadable`, `not checked`. When verified the `.squashfs` member stops at the end of
the data (the tree is accounted for, not an unknown region); otherwise the member keeps the whole payload and a warning is added.
**Verified**: a bundle written by `rauc bundle` (RAUC 1.11.3; Verity Hash/Salt/Size from `rauc info` equal the values firmbom
recomputes against: one-level tree, 4,096 bytes) and a 3 MB bundle with a two-level tree (28,672 bytes, not committed). Not verified:
`format=crypt` bundles (rauc 1.11 refuses `--recipient`); the CMS signature itself (no keyring).

## MDF 4 VLSD (`auto13_mdf4.py`)
`vlsd.txt` (one row per type-1 channel whose `cn_data` leads to `##SD`/`##DZ`/`##DL`): blocks, stored bytes, entries (4-byte length +
bytes, walked), shortest, longest, declared record count, status (`verified` when the stream is intact and entries = records;
`entries differ from the record count`; `damaged entry stream`; `not counted ...`). Channels whose values sit in a VLSD channel group
(4.2 style) are skipped here; that group is counted in `structure.txt`. **Verified**: asammdf 8.8.35 wrote `vlsd_4.10.mf4` and
`vlsd_4.20.mf4` (text and byte-array channels, 7 samples, `S300` so every entry is 300 bytes) and reads 7 samples back; firmbom finds 7
entries per channel and 7 x 304 bytes. Variable-length entries were not produced by asammdf (object arrays are refused), so the
shortest/longest columns are checked only for equal lengths. Fixture generator: `fixtures/auto14/mdf/gen_vlsd.py`.

## ODX-D DTCs (`auto2_odx.py`)
`dtcs.txt` keeps its first four columns (layer, short name, trouble code, display code) and gains: declaring DTC-DOP, its coded bit
length, level, `temporary`, text. **Verified**: odxtools 11.8 on `somersault_dtc.pdx` (odxtools' sample plus hand-written DTC-DOPs of 24
and 16 bit, five DTCs): all fields equal. odxtools repeats inherited DTC-DOPs in the two ECU variants; firmbom lists the declaring layer
only. `test_auto3_odx.py` was updated for the extra columns. Only ODX 2.2 was available.

## Fuzz and tests
`bench fuzz rauc_bundle` 11,843 inputs and `bench fuzz mdf4` 13,927 inputs: no findings (the bench seeds do not hold the new fixtures).
`odx-doc`: 2,830 mutated DTC documents, no exception. Tests: `test_auto14_rauc.py` (6), `test_auto14_mdf4.py` (4 cases), `test_auto14_odx.py` (2).

## Needed outside this lane
`docs/FORMATS.md`: `rauc-bundle` verity record, `mdf4` `vlsd.txt`, `odx-doc` `dtcs.txt` columns.