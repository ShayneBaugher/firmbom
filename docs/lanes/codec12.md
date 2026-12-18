# Lane notes: codec, round 12 (u12/codec)

Scope: `codecs/*`, `handlers/cod12_*`, `tests/test_cod12_*`, `tests/fixtures/cod12/*`. Scratch and reference data:
`D:\firmbom-work\u12\dl\codec` (`lhasa\` test archives, `ref\` lhasa extractions, `s\` scripts, `fuzz\`).

## What was added

| Item | Code | State | Verified against |
|---|---|---|---|
| LHA/LArc `-lh1-` (adaptive Huffman), `-lzs-`, `-lz5-`, stored `-lz4-`, UnLHA32 `-lhx-` | `codecs/lzh_old.py`, `handlers/cod12_lzh.py` (`lzh-old-methods`, priority 58, subclass of the round-1 `Lzh`) | **Opened**: an archive with at least one such member is taken by this handler; those members are decoded, every other member goes to the round-1 code, so mixed archives open whole. A member is stored only when its header CRC-16 agrees (damage: `lzh-crc-mismatch`, nothing stored). `-lz4-` archives were not detected at all before (its tag was not in the magic list); `-lhx-` likewise. `-lh1-` is a fresh implementation of the dynamic tree (leftmost-of-frequency swap, halving rebuild at 32768); `-lhx-` reuses the round-1 `lh_decode` with a 2^20 window | The original producers' archives from the public `lhasa` 0.4.0 test suite (LHarc 1.13, LArc 3.33, LHA for Amiga 1.22/2.12, OS/2, OS-9, MacLHA, Atari LHarc, UnLHA32): every archive in the suite that uses these methods, except the ones hit by the header quirks listed below (header levels 0-2, members up to 2 MiB, so the `-lh1-` tree is rebuilt many times) extract to files whose SHA-256 equals what `lha x` (lhasa 0.4.0, Ubuntu `lhasa`) writes. 19 tests (`tests/test_cod12_lzh.py`), fixtures copied unchanged (`tests/fixtures/cod12/lzh/README.md`). Fuzz: `bench fuzz lzh-old-methods --seconds 120 --seed 1`, 384 execs, no findings |

| ARJ methods 0-4 (check only, no code change) | `legacy_archives.py` | Already **opened**; re-verified | Debian `arj` 3.10.22 (WSL) wrote `-m0`..`-m4` and `-jm` archives of five files (ELF, 300 KB text, 80,000 numbers, 200 KB random, 500 KB zeros; 0.64-1.9 MB per archive): each opens with every file SHA-256 equal to the original, no warning |

## Found, outside this lane's scope (legacy_archives.py)

* Level-2 header whose size field leaves out its closing zero extended-header word (OS-9 `lha_osk_201/h2_*.lzh`): the data start is two bytes early, the CRC check fails and the member is reported `lzh-crc-mismatch` (lhasa reads these correctly).
* Level-1 header whose directory extended header has no trailing separator (`lha_amiga_122/level1.lzh`, `level2.lzh`): the name is built as `subdir/subdir2hello.txt`.
* LHark's `-lh7-` variant (`lhark04d/lh7*.lzh`) is not the LHA `-lh7-` coder; the CRC check refuses it, so it is reported unread, not guessed.
* MacLHA archives wrap members in MacBinary; lhasa strips it, firmbom stores the wrapped bytes.

## Still closed, and why

* `-lh2-`, `-lh3-`, PMarc (`-pm0-`/`-pm1-`/`-pm2-`) and `-lk7-`: no producer in WSL, no public sample set; stay reported unread.
* Other items on the plan list (payload.bin operations, ACE, StuffIt, Compact Pro, PackIt, RAR5 variants, 7z odd cases, ARJ methods): not started in this pass.

## Downloads

`https://github.com/fragglet/lhasa/archive/refs/tags/v0.4.0.tar.gz` (2.6 MB) into `D:\firmbom-work\u12\dl\codec\lhasa`. Used only for its `test/archives` (read as data) and to read the layouts; no code was copied.
