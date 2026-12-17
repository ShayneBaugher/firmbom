# Round 8, lane u8/speed: analysis cost of a big image

Input and method as in `speed7.md`: MikroTik RouterOS 7.16.2 mipsbe npk (10.6 MB), `scan --no-isolate -f json tree
cyclonedx`, `SOURCE_DATE_EPOCH` fixed, CPU is `time.process_time()` of the scanning process on a loaded shared machine.
Scripts: `D:\firmbom-work\u8\dl\speed\scripts\{prof,diff_cf,ytest}.py`.

## Change

`code_features.disasm_chunk` replaces `Cs.disasm` in the two linear sweeps of this package (`section_constants`, used
by the code-match detector, and `patch_presence._sweep`). Capstone's python `CsInsn.__init__` copies every decoded
record and its detail block (`copy_ctypes`, `memmove`) and `insn.operands` copies each operand again; the group test
fetched `groups` twice per instruction. The new decoder yields Capstone's own `CsInsn` class over the decoder's result
array without the copies (`operands` returns the operand records in place), so every attribute is Capstone's own code
reading the same bytes. An instruction is valid only inside its loop iteration (the chunk is released when the loop
leaves it); both sweeps keep only integers. `groups` is fetched once, and `operands` only for instructions that are not
jumps or calls (it is read nowhere else for those). Without the Capstone internals it needs (`_cs`, `_cs_insn`), or for
a buffer that is not `bytes`, `Cs.disasm` is used. `version_args` and `version_symbols` keep a list of instructions
past the loop, so they stay on `Cs.disasm`.

## Measured

| | CPU (no profile) | CPU (cProfile) | code-match detector (cProfile) |
|---|---|---|---|
| before (HEAD d4dd9225) | 220.1 s | 364.9 s | 167 s |
| after | 138.3 s | 248.7 s | 51.8 s |

Seeded random and padded buffers, 1 MiB per architecture (`diff_cf.py`): 54.6 s old, 18.5 s new, constants identical
for x86, x86_64, arm, thumb, aarch64, mipsel, mipseb, riscv32, riscv64 (929 k constants).

## Equality

Same npk, same inputs, SHA-256 equal for `scan.json` (C3E87529...), `sbom.cdx.json` (A88A6C81...) and `tree.jsonl`
(8ED680D4...) between HEAD and this lane. Tests: `tests/test_speed8_capstone_view.py` (per architecture the view
decoder equals the copying decoder; the patch-presence rows equal), plus `test_code_features`, `test_code_match`,
`test_patch_presence*` (46 passed), `test_size_ratchet`, `test_architecture`.

## Checked, not changed

* YARA compile cache: tried (compiled copies named by rule-file hash and yara-python version, `Rules.save`/`yara.load`)
  and dropped. `compile_files` over the 159 bundled files costs 0.55-0.7 s CPU, 0.3 s with warm copies; a scan of a
  5-byte file costs 11-13 s CPU with or without the cache. The 21 s (round 7) and 54 s (this round's cProfile) of
  `yara.compile` are wall-clock waiting on the disk and the virus scanner on a loaded machine, not CPU, and a cache
  file is read from the same disk. Not worth a cache directory in the user's profile.
* Detectors that open `blob_path` directly: the sites that matter map large files (`mmap`), which the 256 KiB read cache
  never served; the rest read a few files. Opens in the analysis phase are not a CPU cost (`nt.open` 815 calls, 8 s
  wall); no change.

## Left (outside this lane's scope)

* `weakness/absint.py` `_sweep` (called from `_sweep_text`, `simulate`) is the biggest remaining Capstone user: 65 s of
  the 249 s cProfile run, 71 binaries. It decodes with `Cs.disasm`. Using `code_features.disasm_chunk` there would
  save roughly the same share as here, but its callers may hold an instruction past the iteration (to be checked
  before the change; `_sweep` is a generator whose results feed `step`). `weakness/` is not in this lane's scope.
* Decoding twice (constants and weakness overview) is now a smaller cost; sharing the decode needs the same absint change.
* `compose/passes/unowned.py` `_proprietary` (29 s cProfile) and `signature_scan` YARA matching (19 s) are out of scope or
  the matching itself.
