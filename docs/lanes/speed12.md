# Round 12, lane u12/speed: analysis cost of a big image

Input and method as in `speed9.md`: MikroTik RouterOS 7.16.2 mipsbe npk (10.6 MB), `scan --no-isolate -f json tree
cyclonedx`, `SOURCE_DATE_EPOCH` fixed, CPU is `time.process_time()` of the scanning process on a loaded shared machine.
Scripts: `D:\firmbom-work\u12\dl\speed\scripts\{prof,cfbench,difft,yexp,callees}.py`. Baseline = `git archive HEAD src`
of the lane's base commit (1f6f0b08).

## Changes

1. `analyze/code_features.py`, MIPS (`_mips_section_constants`): `section_constants` for `mipsel`/`mipseb` decodes each
   *distinct* 4-byte word once (one word in seven in a 1.5 MB text section) and replays the recorded effect over the
   section's words. A MIPS word decodes the same at any address except for the operands that name an address, so a word
   with an immediate (other than `ori`/`addiu`, which take literals) is decoded at two more addresses: an operand equal
   at all three is absolute; one that moves with the address (branch targets that Capstone does not group as jumps) is
   kept as an offset; one that follows the 256 MB region (`jal`/`j` targets that are not grouped as calls) as the 28
   low bits plus the region; anything else (`_AddressDependent`), a section at or past 4 GiB, or a region-dependent
   operand within 4 bytes of a 256 MB boundary keeps the instruction-by-instruction sweep. The memo is per process and
   per byte order, bounded (cleared past 2^20 words). Output is the same list in the same order.
2. `analyze/rules/yara.py`: `RuleSet._matches` matches the data with all rule files compiled into one set (one
   namespace per file) instead of one `match` per rule file (159 passes over every file). Matches are put back in file
   order (stable, so YARA's own order inside a file is kept); the combined set is built on first use (a scan that never
   matches pays nothing); if it does not compile or a file times out the per-file loop runs (and names the slow file as
   before). Measured on 40 blobs of the npk: 21.4 s -> 1.0 s CPU, matches and their order equal.
3. `analyze/strings.py`: `X{n,}` and `(?:X){n,}` written as n copies of X then `X*` (same language, same greedy
   spans; the counted repeat of a two-byte group was 3x slower). `min_len` above 16 keeps the counted form.
4. `analyze/rules/index.py`: `_anchor_ids` looks up an anchor's prefixes in the owner map instead of testing every
   owner (2.9 million `startswith` calls at every start of a scan).
5. `compose/passes/releases.py`: `identity()` in `_identity_releases` returns early when the program's key (letters and
   digits only) is not in the string reduced the same way; every true branch of the function compares a part of the
   string to that key, so the early exit cannot drop one (tested against the unchecked function). The reduction is
   cached (`lru_cache`).
6. `analyze/license_match.py`: the licence index is built with `accumulate` and bulk `extend` instead of a per-hash
   loop (about 1.3 s of the one-time index build).

## Measured (CPU of the scanning process, no profile)

| run | CPU |
|---|---|
| base commit, run 1 (machine loaded) | 147.0 s |
| base commit, run 2 | 118.2 s |
| base commit, run 3 | 112.9 s |
| lane (all changes, before the `ori`/`addiu` shortcut), run 1 | 91.0 s |
| lane, final, run 2 | 74.3 s |
| lane, final, run 3 | 73.7 s |

Alternating runs on the same loaded machine: about 113-118 s -> 74 s (-35 %); the first pair (147 -> 91) ran under
heavier load. cProfile, same npk: 304 s (base) -> 134 s. `code_features.section_constants` 74.7 s -> 14 s; YARA
`match` 28 s -> about 1 s; `strings._scan` 17 s -> 8 s.

## Equality

Same npk, `SOURCE_DATE_EPOCH=1700000000`: SHA-256 of `scan.json` (C3E87529...), `sbom.cdx.json` (A88A6C81...) and
`tree.jsonl` (8ED680D4...) equal between the base commit and this lane. Section-level: `difft.py` compares the old
and the new `section_constants` for every section of every ELF of the scan (all 392 files, 1,321 sections): 0
differences. Tests: `tests/test_speed12_mips_memo.py` (random structured words, both byte orders, section addresses
including a 256 MB boundary and 4 GiB, a second section reusing the memo, the fallback), `tests/test_speed12_analysis_cost.py`
(combined YARA set equals the per-file loop on the bundled rules; string patterns' spans; anchor map; identity
pre-check), plus `test_speed8_capstone_view`, `test_speed9_absint_view`, `test_code_*`, `test_patch_presence*`,
`test_license_*`, `test_own_release`, `test_signature*`, `test_yara_rules`, `test_kb_yara_rules`, `test_stated_releases`,
`test_size_ratchet`, `test_architecture`.

## Checked, not changed

* Other fixed-width architectures (ARM, AArch64): their constant readers use the instruction's address (literal
  pools, PC-relative immediates) and register names, so the word memo does not carry over as is. Not done.
* `weakness/` (outside this lane's scope, `src/firmbom/weakness`): after these changes it is the biggest part of the
  npk scan (about 54 s of 134 s cProfile: `absint.analyze`, `simulate` 33 s, `_sweep_text` 19 s). The same word memo
  would apply to its MIPS sweeps (`_sweep`, `_mips`).
* `compose/passes/unowned.py::_proprietary` (18 s cProfile) is many small regex readers over cached strings with no
  single hot spot; `groups._read_group_files` -> `_own_format_release` (5.7 s) the same.
* A Yocto wic image was not found among the lanes' downloads; only the npk was measured.
