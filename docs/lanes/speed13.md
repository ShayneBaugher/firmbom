# Round 13, lane u13/speed: weakness analysis cost

Input and method as in `speed12.md`: MikroTik RouterOS 7.16.2 mipsbe npk (10.6 MB), `scan --no-isolate -f json tree
cyclonedx`, `SOURCE_DATE_EPOCH=1700000000`, CPU is `time.process_time()` of the scanning process on a loaded shared
machine. Scripts: `D:\firmbom-work\u13\dl\speed\scripts\{run,prof,diffsweep,diffanalyze}.py`. Baseline = `git archive
HEAD src` of the lane's base commit (e9c224dd).

## Where the time was (cProfile of the base, 188 s)

`weakness.absint.analyze` 80 s: pass 1 `_sweep_text` 29 s (every instruction of every code section decoded by Capstone,
about 2.6 M instructions, to find calls, jumps and returns), pass 2 `simulate` 49 s (505 k simulated instructions:
Capstone decode of the blocks 10 s, `Simulator.step` 37 s).

## Changes (`src/firmbom/weakness/absint.py`, new `weakness/mipsview.py`; `analyze/code_features.py` only renames
`_mips_decode` to `mips_decode` so the weakness package may import it)

1. Pass-1 sweep, MIPS (`_mips_sweep_records`, `_sweep_mips_section`): the sweep reads, per instruction, only its group
   (call / jump / return), whether it falls through (`_unconditional`) and its first operand when that is an immediate.
   Each *distinct* 4-byte word is decoded once into `(kind, unconditional, mode, value)`; a word with a direct target is
   decoded at two more addresses (far from 0 and from 4 GiB, three different 256 MB regions) to tell an absolute target
   from `address + offset` (branches) or `region + 28 bits` (`j`/`jal`). The section is then replayed from the records in
   address order (same insertion order into `calls`, `pred_count`, `cond_pred`). Falls back to the old sweep for a word
   that moves with its address another way, a section off a 4-byte boundary or at/over 4 GiB, a jump in the last word of
   a 256 MB region, or a target that would leave 32 bits. The budget is charged in bulk; on an overrun `decoded_insns` is
   what the instruction-by-instruction sweep reports.
2. `Simulator.step`: `ins.groups` read once instead of up to four `ins.group(...)` calls (each builds the list); register
   id -> canonical name cached per architecture (`_REG_CANON`, ids never change their name) for `arch_reg` and the
   `regs_write` loop; `_T` is a plain attribute instead of a property built on every use.
3. Pass-2 block decode, MIPS (`weakness/mipsview.py`, `_disasm_block(..., arch)`): a block is rebuilt from per-word
   templates (mnemonic, id, groups, written registers, operand specs) by `MipsInsn`, which carries exactly what the
   simulator reads. A word with an immediate other than the literal-only mnemonics (`addiu ori lui andi ...`) is decoded
   at the two other addresses and every immediate that moves with the address is re-derived (relative or region form);
   anything else, an odd start, a region edge, or a target outside 32 bits makes `block()` return None and the block is
   decoded by Capstone as before. A word the decoder rejects ends the block exactly where `Cs.disasm` stops. On the npk no
   block fell back (10,972 + 10,192 blocks).

## Measured (CPU of the scanning process, no profile; machine loaded, so compare neighbours)

| run | CPU |
|---|---|
| base b1 / b2 / b3 / b4 | 92.2 / 99.2 / 106.2 / 87.6 s |
| lane, changes 1+2 only (n1, n2) | 70.5 / 82.8 s |
| lane, final n3 / n4 / n5 | 80.0 / 72.4 / 61.8 s |

Interleaved pairs: b3 106.2 -> n3 80.0, b4 87.6 -> n4 72.4; the base's best run (87.6) against the lane's best (61.8) is
-29 %, mean base 96.3 -> 71.4 s (-26 %). cProfile (same npk, base 188 s -> 149 s after changes 1+2): `weakness.analyze`
80 s -> 47 s, `_sweep_text` 29 s -> a few seconds. Section-level: `diffsweep.py` (8 largest ELFs: all tables of the new sweep
equal the old sweep; 11.9 s -> 3.4 s including the memo's own decode) and `diffanalyze.py` (`analyze()` of every mips ELF
of the npk, extracted copy from round 12, with and without the block view: 0 differences in `BinaryAnalysis`, calls
included; 31.0 s -> 13.5 s CPU in total).

## Equality

Same npk, `SOURCE_DATE_EPOCH=1700000000`: SHA-256 of `scan.json` C3E87529..., `sbom.cdx.json` A88A6C81...,
`tree.jsonl` 8ED680D4... equal in all 4 base runs and all 5 lane runs (and equal to the round-12 hashes). Full values:
scan.json C3E87529FBD655765CD4AFA40D32D4E76FCBC68A6338147E4C93B3E7B7033000, sbom.cdx.json
A88A6C81CC7D79FEF0EA84BA47337ADA031EB4ECFC08B6B4D7D755A11FF86EA6, tree.jsonl
8ED680D4524ED3005677B6B12C7B68C77B0FCF39F59B320B70610A91CDC1913F.
Tests: `tests/test_speed13_weakness_sweep.py` (random structured words incl. j/jal/branches/bal/jalr/jr, both byte orders,
section addresses on a 256 MB boundary and near 4 GiB, trailing bytes, budget overrun and exact budget, region edge,
fallbacks), `tests/test_speed13_mips_block.py` (every attribute the simulator reads equals Capstone's on 1,000+ valid words
at four start addresses and both byte orders, rejected word ends the block, declined starts, simulator state equal with
and without the view), plus `test_weakness`, `test_speed9_absint_view`, `test_speed8_capstone_view`,
`test_speed12_mips_memo`, `test_review_cwe134`, `test_review15_fixes`, `test_size_ratchet`, `test_architecture`.

## Checked, not changed

* ARM / AArch64 / x86: the pass-1 sweep and the blocks still use Capstone (the sweep through the round-9 view decoder).
  No ARM or AArch64 image was measured in this lane (only the npk), and their sweep needs the instruction's address for
  PC-relative targets and Thumb/ARM mode handling, so a word memo would need the same probing per target form. Not done;
  the MIPS templates (`mipsview`) are the model if one is needed.
* `Simulator.step` itself is now the largest weakness cost (about 27 s of a 149 s cProfile run, `_mips` 9 s): the abstract
  state is a dict of tuples per instruction. A per-word precompiled effect would change the simulator's structure; not
  attempted.
* `code_features._mips_section_constants` and the weakness sweep decode the same distinct words separately (two memos, two
  record shapes); sharing one decode would couple `analyze` and `weakness`. Left.
* Remaining scan cost outside weakness (cProfile): `strings._scan` 12 s, `section_constants` 15 s, `_own_format_release`
  8 s, `placement._join_project_member` 4.5 s.
