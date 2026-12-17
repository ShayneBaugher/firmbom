# Round 9, lane u9/speed: analysis cost of a big image

Input and method as in `speed8.md`: MikroTik RouterOS 7.16.2 mipsbe npk (10.6 MB), `scan --no-isolate -f json tree
cyclonedx`, `SOURCE_DATE_EPOCH` fixed, CPU is `time.process_time()` of the scanning process on a loaded shared machine.
Script: `prof.py` of round 8. Baseline = `git archive HEAD src` of the lane's base commit (8c830acc).

## Change

`weakness/absint.py`:

* `_sweep` (the linear sweep behind `_choose_arm_mode` and the pass-1 sweep `_sweep_text`) decodes through
  `code_features.disasm_chunk` instead of `Cs.disasm`. Callers checked: `_choose_arm_mode` reads `ins.size`;
  `_sweep_text` reads address, size, groups, mnemonic and the first operand's immediate (`_direct`,
  `_unconditional`) and stores only integers. Neither keeps an instruction past its loop iteration. The generator
  reads `ins.address + ins.size` after the consumer resumed, still inside the chunk's lifetime.
* `_sweep_text` reads `ins.groups` once per instruction. Capstone's `ins.group(g)` is `g in ins.groups`, and `groups`
  builds a list from the detail block on each call (up to three calls per instruction here: 9.3 M `group` calls, 13.6 M
  list builds in the profile).
* Left on `Cs.disasm`: `_disasm_block`, `_plt_namer` and the summary/simulate loops. They materialise a list of
  instructions and the simulator reads them after the decode loop, so the view decoder's lifetime rule does not hold.

## Measured (no profile, CPU of the scanning process)

| run | CPU |
|---|---|
| base commit, run 1 (concurrent with the lane's run) | 168.6 s |
| base commit, run 2 | 165.5 s |
| lane, view decoder only (commit 1) | 149.1 s |
| lane, view decoder + one `groups` read per instruction | 115.8 s |

Machine load varies between runs (round 8 measured 138 s for the same code as "base" here), so the figures are
indicative: about 30 % less CPU. cProfile of the commit-1 tree: `_sweep_text` 32 s (was 65 s), `weakness.absint.analyze`
69 s.

## Equality

Same npk, `SOURCE_DATE_EPOCH` fixed: SHA-256 of `scan.json` (C3E87529...), `sbom.cdx.json` (A88A6C81...) and
`tree.jsonl` (8ED680D4...) equal between the base commit and this lane (both after the first and the second change).
Tests: `tests/test_speed9_absint_view.py` (per architecture, i386/x86_64/aarch64/armv7 ARM and Thumb/mips32: the sweep
rows and the pass-1 tables equal those of the copying decoder), `test_speed8_capstone_view`, the weakness tests,
`test_size_ratchet`, `test_architecture`.

## Checked, not changed

* Sharing one decode between the code-match detector (`section_constants`) and the weakness overview: the two decode
  the same sections but need different things at different times (constants per section in address order over the
  detector's own chunking, with its own resynchronisation rule; the weakness sweep resynchronises differently, per
  architecture mode, with the ARM/Thumb choice made first, and needs the group and the first operand only). A shared
  decode would have to keep every instruction of every binary alive (millions of Capstone records, the view decoder's
  lifetime rule forbids it) or re-encode them in a side table; the saving after this lane's change is the weakness
  sweep's remaining decode (about 12 s of a 250 s cProfile run). Not clean, not done.
* `compose/passes/unowned.py::_proprietary` (21.6 s cumulative in the cProfile run, of which 14.6 s in
  `groups._read_group_files`): 2.2 s string extraction (cached per file), 1.9 s licence scan, 7.8 s
  `releases._own_format_release` over 204 files (many small regexes, no single hot spot), 3.3 s
  `placement._join_project_member` (1.29 M `fullmatch` calls of every project's member patterns against each file). No
  hot spot that can be removed without changing what is matched; an index over the member patterns would have to
  reproduce `fullmatch` exactly and was not attempted. The wall time of these is mostly file reads on the loaded disk.
* `code_features.section_constants` is now the biggest Capstone user (about 57 s of a cProfile run): `insn.groups`
  (a ctypes slice per instruction) and `operands` are what is left of the decode cost.
