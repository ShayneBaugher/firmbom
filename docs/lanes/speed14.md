# Round 14, lane u14/speed: ARM, Thumb and AArch64 scan cost

Method as in `speed13.md`: `scan --no-isolate -f json tree cyclonedx`, `SOURCE_DATE_EPOCH=1700000000`, CPU is
`time.process_time()` of the scanning process on a loaded shared machine, baseline = `git archive` of the lane's base
commit (98c8dacc). Inputs: the MikroTik RouterOS 7.16.2 mipsbe npk (the round 12/13 input) and a public ARM firmware,
Netgear R7000 V1.0.11.136 (`closed-corpus/dl/netgear-r7000`, 31.7 MB zip, 706 executables, ARMv7 userland and kernel
modules; the extracted root file system, 437 ELF files, is in `D:\firmbom-work\u14\dl\speed\r7\rootfs` for the section
level checks). Scripts: `D:\firmbom-work\u14\dl\speed\scripts\{run,prof,profw,diffcf,cfb,mode,fbk}.py`.

## Where the time was (cProfile of the base on the R7000, 543 s)

`analyze.code_features.section_constants` 245 s (ARM and Thumb decodings of every executable section: 23 M Capstone
instructions), `weakness.absint.analyze` 138 s (pass-1 sweep 52 s, block simulation 50 s, `plt_name` 20 s, mode choice
12 s), `strings._scan` 26 s, `signature_scan` 32 s, `compose._proprietary` 33 s, `_join_project_member` 14 s. On the npk
nothing ARM runs; the profile is the one of speed13 (strings 12 s, `_own_format_release` 10 s, `_join_project_member` 5 s).

## Changes

1. `analyze/armmemo.py` (new), called from `code_features.section_constants` for `arm`, `thumb` and `aarch64`: each
   distinct instruction word is decoded once into what the sweep reads (record shapes in the module docstring) and the
   section is replayed from the records. ARM and AArch64: 4-byte words. Thumb: a unit is one or two halfwords, keyed by
   both; an `it` makes the following instructions decode differently (their mnemonics carry the condition), so from an
   `it` up to four instructions past the last `it` seen (nested ones included; measured against Capstone over random
   sequences, `scripts/itprobe3.py`) are decoded by Capstone itself, in one call, as the plain sweep does. The replay
   follows the plain sweep's call structure (a call ends at a rejected word and at `SWEEP_CHUNK`; Capstone clears the IT
   state at each call), so the instruction index used by the `movw`/`movt` joins is the same. A word with an immediate
   operand is decoded at three addresses (Thumb: one in the other 4-byte alignment) and memoised only when the record is
   the same (AArch64 `ldr` literal: when the target moves with the word); otherwise it is decoded where it sits every
   time (`_COMPLEX`). Sections at odd or huge addresses keep the plain sweep.
2. `weakness/armsweep.py` (new) and `absint._sweep_text`: the ARM-mode pass-1 sweep by word memo, the same replay as
   the MIPS one of round 13 (`_sweep_mips_section`, now with `delay`, `clear_low` and `limit` parameters). Capstone's
   ARM immediates are signed 32-bit, so a section reaching 2 GiB or a target outside 0..2 GiB keeps the plain sweep.
3. `absint._choose_arm_mode`: the 16 KiB coverage of the two instruction sets from the word memos (`armsweep.records`,
   `armmemo.thumb_coverage`) instead of two Capstone sweeps per binary.
4. `absint._disasm_block`: Capstone's own instruction objects over the decoder's result array (the round 9 view) instead
   of a `CsInsn` copy per instruction, for the blocks of every architecture but MIPS (which keeps `mipsview`); both
   callers read integers and strings off an instruction and keep none.
5. `absint._plt_namer`: one Capstone decoder for the PLT stubs (was one per distinct PLT address) and `disasm(..., count)`
   instead of decoding 16 instructions and keeping 8.
6. `compose/passes/placement.py`: `_member_hits` joins the file's trailing path parts once per slash count instead of
   once per member pattern, and counts the slashes of a pattern once.

## Measured (CPU of the scanning process, no profile; machine loaded, so compare neighbours)

Final runs are in the table at the end; raw runs in `D:\firmbom-work\u14\dl\speed\out\{b,n}{r7,npk}*.log`.
Section level (`diffcf.py`: old and new `section_constants` of every section of the R7000's ELFs, 400 largest files, 3,064
sections): 0 differences, 98.7 s -> 24.8 s; the 8 largest files: 70.6 s -> 16.5 s. Weakness (`profw.py`, `analyze()` of
the 150 largest ARM ELFs, calls, decoded and simulated instruction counts all compared): identical, 123.9 s -> 72.2 s.
cProfile of the R7000: 543 s -> 236 s.

## Equality

R7000, `SOURCE_DATE_EPOCH=1700000000`: SHA-256 of `scan.json` 88848B1DDF8489BCF9C02E6270A4E34471E210841D582E580D5593838A01462B,
`sbom.cdx.json` 703D57508B2799FBC0D4C29ECCB85759498CAB49707F37C50B3B428FF47ACC4F, `tree.jsonl`
D7337B0CD8DC2677CE0E9F67B7247757EC4AB5C5755669838FE1089D918C6FC2: equal between the base commit and the lane in every run.
npk: `scan.json` C3E87529FBD655765CD4AFA40D32D4E76FCBC68A6338147E4C93B3E7B7033000, `sbom.cdx.json`
A88A6C81CC7D79FEF0EA84BA47337ADA031EB4ECFC08B6B4D7D755A11FF86EA6, `tree.jsonl`
8ED680D4524ED3005677B6B12C7B68C77B0FCF39F59B320B70610A91CDC1913F: the round 13 values, equal in every run.
Tests: `tests/test_speed14_arm_memo.py` (random ARM, Thumb with dense `it` blocks, nested `it`, chunk edges, 32-bit
units, AArch64 with `movz`/`movk`/`ldr` literal/`adr`/`prfm`, odd and huge section addresses, warm memo; a mutation of
the IT window fails it), `tests/test_speed14_arm_sweep.py` (ARM-mode pass-1 tables, budget overrun and exact budget,
tail bytes, sections near 0 and 2 GiB, block decoder equal to `Cs.disasm`, mode-choice coverage equal to the sweep's),
`tests/test_speed14_member_hits.py`, plus `test_code_*`, `test_speed12_mips_memo`, `test_speed13_weakness_sweep`,
`test_speed13_mips_block`, `test_speed9_absint_view`, `test_speed8_capstone_view`, `test_weakness`, `test_review_cwe134`,
`test_review15_fixes`, `test_project_members`, `test_minor_line_member`, `test_stated_project`, `test_size_ratchet`,
`test_architecture`.

## Not verified on a real sample / left

* AArch64: the memo is checked against the plain sweep on random words only (no AArch64 firmware was measured in this
  lane; the R7000 is 32-bit ARM). The same code path, so a real image should be run through `diffcf.py` before relying on it.
* Thumb pass-1 sweep of the weakness analysis (a binary whose code is mostly Thumb, Cortex-M firmware) and the block
  views of ARM, AArch64 and x86 (templates as `mipsview`) were not attempted: Thumb needs the IT handling above, and the
  simulator reads shifts, memory operands and `op_str` that a template would have to carry.
* `Simulator.step` / `_arm` is now the largest weakness cost (about 27 s of the 236 s R7000 profile).
* Other remaining costs on the R7000 profile: `strings._scan` 19 s, `signature_scan._hits_for` 22 s,
  `compose._proprietary` 23 s, `audit/secrets.scan_content` 15 s (outside this lane's scope), the Thumb replay loop 9 s.
  `_own_format_release` reads the whole binary and runs two regex passes per call; a per-node cache was not measured.

## Final runs (no profile, CPU seconds)

| input | base | lane |
|---|---|---|
| R7000, batch 1 (4 runs at once) | 242.3 | 144.3 (before the placement change) |
| R7000, batch 2 (final code) | 223.1 | 132.2 |
| npk, batch 1 | 72.3 | 71.4 (before the placement change) |
| npk, batch 2 (final code) | 69.2 | 65.4 |
| npk, one run alone | | 58.2 (inline version of the placement change) |

R7000: 232.7 -> 138.3 s mean (-41 %). npk: 70.8 -> 65.4..71.4 (-0..8 %; no ARM code there, so only the placement change and noise).