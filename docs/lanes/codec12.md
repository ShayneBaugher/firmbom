# Lane notes: codec, round 12 (u12/codec)

Scope: `codecs/*`, `handlers/cod12_*`, `tests/test_cod12_*`, `tests/fixtures/cod12/*`. Scratch and reference data:
`D:\firmbom-work\u12\dl\codec` (`lhasa\` test archives, `ref\` lhasa extractions, `s\` scripts, `fuzz\`).

## What was added

| Item | Code | State | Verified against |
|---|---|---|---|
| LHA/LArc `-lh1-` (adaptive Huffman), `-lzs-`, `-lz5-`, stored `-lz4-`, UnLHA32 `-lhx-` | `codecs/lzh_old.py`, `handlers/cod12_lzh.py` (`lzh-old-methods`, priority 58, subclass of the round-1 `Lzh`) | **Opened**: an archive with at least one such member is taken by this handler; those members are decoded, every other member goes to the round-1 code, so mixed archives open whole. A member is stored only when its header CRC-16 agrees (damage: `lzh-crc-mismatch`, nothing stored). `-lz4-` archives were not detected at all before (its tag was not in the magic list); `-lhx-` likewise. `-lh1-` is a fresh implementation of the dynamic tree (leftmost-of-frequency swap, halving rebuild at 32768); `-lhx-` reuses the round-1 `lh_decode` with a 2^20 window | The original producers' archives from the public `lhasa` 0.4.0 test suite (LHarc 1.13, LArc 3.33, LHA for Amiga 1.22/2.12, OS/2, OS-9, MacLHA, Atari LHarc, UnLHA32): every archive in the suite that uses these methods, except the ones hit by the header quirks listed below (header levels 0-2, members up to 2 MiB, so the `-lh1-` tree is rebuilt many times) extract to files whose SHA-256 equals what `lha x` (lhasa 0.4.0, Ubuntu `lhasa`) writes. 19 tests (`tests/test_cod12_lzh.py`), fixtures copied unchanged (`tests/fixtures/cod12/lzh/README.md`). Fuzz: `bench fuzz lzh-old-methods --seconds 120 --seed 1`, 384 execs, no findings |

| ARJ methods 0-4 (check only, no code change) | `legacy_archives.py` | Already **opened**; re-verified | Debian `arj` 3.10.22 (WSL) wrote `-m0`..`-m4` and `-jm` archives of five files (ELF, 300 KB text, 80,000 numbers, 200 KB random, 500 KB zeros; 0.64-1.9 MB per archive): each opens with every file SHA-256 equal to the original, no warning |

## Round-12 continuation

* **LZH header quirks fixed** (`legacy_archives.py`, now in scope): OS-9 level-2 headers whose size leaves out the closing zero word (data start two bytes early; detected only when the chain ends exactly at the stated size with no terminator and a zero word follows); a directory extended header without a trailing separator (`subdir/subdir2` + `hello.txt`); MacLHA members (OS id `m`): the 128-byte MacBinary header is stripped after the CRC-16 check, only when every fixed field, the name and the fork lengths agree. Checked against `lha x` (lhasa 0.4.0) on all 161 archives of the lhasa suite: 150 equal; the 11 left are LHark's own `-lh7-` (a different coder, reported unread), and lhasa-specific renaming/symlink sanitising in `regression/*`. 6 more tests in `tests/test_cod12_lzh.py`.
* **Android payload.bin delta operations**: nothing to add. AOSP's `update_metadata.proto` (main, fetched 2026-12-18) has no `REPLACE_ZSTD`; its operation types are REPLACE, REPLACE_BZ, REPLACE_XZ, ZERO, DISCARD, SOURCE_COPY, SOURCE_BSDIFF, BROTLI_BSDIFF, PUFFDIFF, ZUCCHINI, LZ4DIFF_*, which `and_payload.py` already names. SOURCE_BSDIFF/BROTLI_BSDIFF/PUFFDIFF patch blocks of the old partition, which a payload does not carry; they could only run if the engine offered a base image from a sibling, an engine hook outside this lane. Not built (no delta_generator in the Ubuntu archive).
* **RAR5 variants, `rar` 7.00 (WSL) as producer**: m0-m5, 128 KB to 512 MB dictionaries, solid (+ `-md32m`), recovery record, BLAKE2 hashes, extended times, dedup (`-oi`), links, multi-volume (set opens from part 1), SFX (opens as the ELF stub) all equal the originals; header-encrypted and data-encrypted archives are named with the password reason. **One defect found**: a solid archive that starts with an empty file (default `rar` order puts it first) writes a 13-byte block for it that carries the Huffman tables for the next member; `handlers/rar.py::_read_member` returns early for `size == 0` and so the next member fails with "RAR5 block without Huffman tables" and the rest of the chain is dropped. The fix is one line (`if size == 0 and not any(fr[2] for fr in mem.frags)`), made and checked (both solid samples then open fully) but **reverted because `rar.py` is outside this lane's scope**; the coordinator should apply it. RAR 4 could not be produced (`rar` 7 writes only RAR5).
* **ACE**: no producer (the compressor is a Windows program; `unace` only reads) and no public sample set found: stays named. StuffIt, Compact Pro, PackIt: no producer or public sample set in WSL: not started.
* **CAB**: `gcab -z` (MSZIP, 1.6 MB, several CFDATA blocks) and `gcab` (stored) archives of nine files open with every SHA-256 equal; no LZX/Quantum producer is installable (7-Zip cannot write CAB, `lcab` could not be installed), those keep the round-6 tests.
## Still closed, and why

* `-lh2-`, `-lh3-`, PMarc (`-pm0-`/`-pm1-`/`-pm2-`) and `-lk7-`: no producer in WSL, no public sample set; stay reported unread.
* Other items on the plan list (payload.bin operations, ACE, StuffIt, Compact Pro, PackIt, RAR5 variants, 7z odd cases, ARJ methods): not started in this pass.

## Downloads

`https://github.com/fragglet/lhasa/archive/refs/tags/v0.4.0.tar.gz` (2.6 MB) into `D:\firmbom-work\u12\dl\codec\lhasa`. Used only for its `test/archives` (read as data) and to read the layouts; no code was copied.
