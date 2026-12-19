# Round 15, lane u15/speed: scan cost leftovers

Method as in `speed14.md`: `scan --no-isolate -f json tree cyclonedx`, `SOURCE_DATE_EPOCH=1700000000`, CPU is
`time.process_time()` of the scanning process on a loaded shared machine, baseline = `git archive` of the lane's base
commit (4cb8862a). Inputs: MikroTik RouterOS 7.16.2 mipsbe npk and Netgear R7000 V1.0.11.136 (ARMv7). Scripts:
`D:\firmbom-work\u14\dl\speed\scripts\run.py` (plus the lane's micro-benchmarks in `D:\firmbom-work\u15\dl\speed`).

## Where the time was (cProfile of the base on the R7000, 361 s wall of profile, 323 s CPU)

`strings._scan` 32 s (2,159 files), `weakness` 95 s (`step` 40 s, `_sweep_text` 20 s), `section_constants` 51 s (Thumb
29 s, ARM 20 s), `audit/secrets.scan_content` 26 s (1,769 files), `placement._member_hits` 11.6 s (611 calls, 19 ms each),
`_own_format_release` 11.4 s (190 files), about 32,000 file opens (13 s; each detector opens the file again).

## Changes

1. `compose/passes/memberindex.py` (new), used by `placement._member_hits`: the member patterns of all signatures (5,456
   patterns, 3,696 of them plain literals) are kept in tables built once per signature list: literal patterns by slash
   count and string (a dictionary lookup), patterns that start with a literal of two or more characters by their first
   two characters (then `startswith` and the pattern), the rest tried one by one. The matches are put back in
   (signature, pattern) order, so hits and the "most specific pattern" tie-break are the plain loop's. 6.1 ms -> 0.4 ms
   per call over the real database (`D:\firmbom-work\u15\dl\speed\mb.py`: 600 calls, 3.64 s -> 0.25 s).
2. `audit/secrets.py`: `classify_key` is memoised (313,000 calls, pure); `_is_text` counts printable bytes with
   `bytes.translate` instead of a Python loop; the line-start table is built when a match needs a line number (a
   binary without a token never builds it); each per-line pattern is searched only when its literal is in the line
   (`option`, `</`, `=`/`:`, `password` for netrc, `:` for pgpass, `createUser`, `community`/`com2sec`). Findings over the
   R7000 root file system (1,554 files): identical (SHA-256 of the findings' repr equal), 23.6 s -> 12.4 s CPU under cProfile.
3. `weakness/absint.py` `Simulator.step`: an ARM instruction that is neither a call, jump nor return and has no case in
   `Simulator._arm` (`cmp`, `tst`, `nop`, `ldm`...; the others are `_ARM_MODELLED` plus `ldr*`/`str*`)
   only clobbers what it writes, so `_arm` and the operand decode are skipped. `analyze()` of the 150 largest ELFs of the
   R7000 root file system (calls, decoded and simulated counts, arch, budget flags): identical. The CPU gain is within
   noise (101.7 s -> 101.9 s for 150 files; 74 % of the simulated ARM instructions have a case), so this is a small change.
4. `analyze/strings.py`: the common case of a run (not longer than the cap) is appended without the `_pieces` call and
   the slice copy; 965,228 strings over the R7000 root file system, identical, 12.4 s -> 11.0 s.

## Tried, not kept

* Wide (UTF-16) strings through the zero bytes of the odd positions (`00{4,}` per alignment, the printable class only
  inside the runs): same spans as the regex (checked on 40 files), but not faster (1.36 s -> 1.61 s): the zero runs of
  executables are too many.
* `_C_STRING` with a lookahead first: 13 % on the regex, not kept.

## Not done (measured, left)

* `_own_format_release` runs for 190 distinct files, so a per-node cache would hit nothing; its cost is the three regex
  passes over each file (about 14 MB/s). The cost of `_C_STRING` is the matches it makes.
* Thumb replay loop (`armmemo.thumb_section_constants`, 15 s self) and the ARM/Thumb/AArch64/x86 block views for the
  weakness sweep: not attempted; the loop is already one dictionary lookup and a few integer tests per halfword.
* File opens: each detector opens each file again (about 32,000 opens, 13 s under cProfile on this machine);
  `extract/engine._appended_archive` alone opens 9,178 times (out of scope: `extract/`).
* `scripts/diffcf.py` on a real AArch64 firmware: none was found in the lane's time; AArch64 stays checked on random
  words only, as in round 14.

## Equality and measured

R7000, `SOURCE_DATE_EPOCH=1700000000`, base and lane equal: `scan.json` 88848B1DDF8489BCF9C02E6270A4E34471E210841D582E580D5593838A01462B,
`sbom.cdx.json` 703D57508B2799FBC0D4C29ECCB85759498CAB49707F37C50B3B428FF47ACC4F, `tree.jsonl`
D7337B0CD8DC2677CE0E9F67B7247757EC4AB5C5755669838FE1089D918C6FC2. npk: `scan.json` C3E87529FBD655765CD4AFA40D32D4E76FCBC68A6338147E4C93B3E7B7033000,
`sbom.cdx.json` A88A6C81CC7D79FEF0EA84BA47337ADA031EB4ECFC08B6B4D7D755A11FF86EA6, `tree.jsonl`
8ED680D4524ED3005677B6B12C7B68C77B0FCF39F59B320B70610A91CDC1913F (the round 13/14 values).

Final runs, four at once on the loaded machine (CPU seconds, no profile): R7000 base 200.7, lane 192.8 (-4 %); npk base 86.8,
lane 86.8. The gain is small on whole scans: the member lookup (about 11 s of cProfile time) and the secrets scan are
real, but the rest of the profile (strings regex, ARM decoding, weakness simulation) is untouched and the machine's load
is larger than the change.

Tests: `tests/test_speed15_member_index.py` (literal and prefix extraction, hand-built lists, 1,000 paths of the real
database against the plain loop in both plugin-directory modes), `tests/test_speed15_scan_cost.py` (`_is_text` against
the byte loop, lazy line numbers, every prefiltered line rule still firing, the ARM skip list against `_arm`'s source),
plus the secrets, weakness, speed 9-14, member, size-ratchet and architecture tests (466 passed).
