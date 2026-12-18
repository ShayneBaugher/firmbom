# Lane notes: harden, round 13 (fuzz, differential and bomb review over the round 12 additions)

Branch `u13/harden`. Scope: `src/firmbom/extract/*`, `bench/fuzzall/*`, `bench/fuzz.py`, `tests/test_hard_*`, `tests/fixtures/hard/*`.
Run outputs: `D:\firmbom-work\u13\dl\harden` (`fz1`, `fz2`, `fz3`, `diffs`). Tests: `tests/test_hard_round13.py` (31 cases, about 4.5 minutes
on the loaded machine: the mutation sweeps run one scan per mutant).

## 1. Fuzz (`python -m bench.fuzzall`, hang limit 10 s, loaded machine)

| run | handler | seconds, seed: execs | findings |
|---|---|---|---|
| fz1 | blf | 120/1: 12,777 | none |
| fz1 | can-asc, can-trc, candump | 120/1: 41,108 / 41,100 / 27,404 | one `partial` each (see below) |
| fz1 | peak-sym | 120/1: 16,972 | none |
| fz1 | fibex, cdd | 120/1: 2,369 / 820 | none (slow: pure-Python XML walk) |
| fz1 | lzh-old-methods | 120/1: 4,436 | none |
| fz2 (after the fixes) | blf, fibex, cdd, jffs2 | 100/2: 12,777 / 1,561 / 781 / 8,765 | none |
| fz3 | tplink-fw, terminfo-compiled, kmod-index, ld-so-cache, openpgp-keyring, cirrus-wmfw, cirrus-wmdr, rp2040-image, esp-app-image | 60/3 each | none (see the log for counts) |

No `hang`, `crash`, `memory`, `budget`, `path` or `untyped` finding in any run. The `partial` findings are text logs cut at a line
boundary (a `.asc`/`.trc`/candump file has no end marker, so a cut at a line is a complete file); `can-asc`, `can-trc`, `candump`
and `peak-sym` are now in `PARTIAL_OPT_OUT` in `bench/fuzzall/driver.py` with that reason (the other text formats already were).

## 2. Defects found and fixed (each probed alone with a script, measured before and after)

* **FIBEX: a multiplexer graph made every frame walk the whole graph (90 s for a 900 KB file).** `sig_names` followed `PDU-REF`s up to 4,096
  PDUs per PDU instance, each visit scanning the PDU's subtree three times, and the frame loop did it again for each of 3,000 frames;
  only the first 64 names of a frame are listed. Now the result is remembered per PDU, a frame stops collecting at 64 names (identical
  output: the first 64 of the same depth-first order), the walk has a global budget of 1,000,000 PDU steps (a warning names it) and
  calls `ctx.check`. 1.5 s for the same file.
* **FIBEX and CDD: no depth or size limit on the XML tree.** The listing code scans a subtree per `FRAME`/`PDU`/`ECU` element, so
  `FRAME` elements nested 100,000 deep cost the square of that, and the document held in memory was only bounded by the byte cap. New
  `extract/xmlsafe.py: parse_bounded` reads through the incremental parser in 1 MiB chunks (calling `ctx.check`), refuses nesting over
  256 and more than 4,000,000 elements with a typed `NotThisFormat`. Real FIBEX/CDD files nest 10 to 20 deep.
* **BLF: an object inside a container whose size field says 4 GiB kept every later container in memory.** The reader keeps the incomplete
  tail of a container in `pending` and concatenates the next container to it, so one such object followed by up to 256 containers of
  64 MiB held up to 16 GiB and copied it at each step. Objects over 16 MiB (`MAX_OBJECT`; the largest real ones are 64 KiB packets)
  now end the container with a warning.
* **JFFS2 candidate scan: 16 MiB of bare magic bytes after a volume cost 37 s in the head probe, and the same in `extract` and the
  carve probes.** Each `85 19` pair was a candidate that cost a seek, a read and a CRC, with no `ctx.check` in between. The candidate
  regex now needs a known node type after the magic (a run of bare magic bytes gives no candidates; a run of `85 19 01 e0` gives
  one per 4 bytes), the 12 header bytes come from the chunk, the offset-0 head scan stops at the first candidate past the 1 MiB gap
  (the volume end it computes is unchanged), and `_j_nodes` takes a `check` hook called every 65,536 candidates (used by `extract`).
  Head probe of the 16 MiB tails: 0.07 s (typed) and 1.2 s (bare). A full walk of 16 MiB of typed candidates (the extract and non-zero
  offset paths) still takes 29 s, which the time limit now ends; it is not a limit on output or memory.

Not defects, checked and recorded:

* Late DOCTYPE: a comment longer than 64 KiB pushes an entity declaration past the handlers' DOCTYPE check. Expat 2.7.1's amplification
  guard stops a ten-level 10x bomb at once (1.7 s, typed); the test keeps it that way.
* `-lh1-` decode cost: a 1 MiB random stream claiming 64 MiB ends in 6.7 s (`CodecError`, linear in the stream; `-lzs-` 2 s, `-lz5-`
  1.3 s). The tree rebuild happens once per 32,768 codes (about 600 node steps), so it is not a cost driver. Output per member is
  capped at 64 MiB and `ctx.check` runs every 32 KiB of output.
* BLF containers: 12 containers of 60 MiB zeros end in 5.5 s; the inflate is capped by the declared size per container.

## 3. Differential against 7-Zip 23.01 and unblob 26.11.26 (WSL `binsbom`), 92 samples

Samples: every `.lzh`, `.lzs`, `.lha`, `.rar` and `.cab` fixture in the repository (29, 6, 1, 47, 9), run with `bench/fuzzall/ref_run.py`
(7-Zip) and a local loop for unblob (`ref_run.py` passes `-f` with a pre-created directory, which makes this unblob write nothing;
the loop runs `unblob -e <new dir>` instead). Reports: `D:\firmbom-work\u13\dl\harden\diffs\report.md`.

Gaps by content hash, each looked at:

* MacLHA (2 samples): both tools keep the MacBinary header (256 and 18,304 bytes for files of 11 and 18,092 bytes of data); firmbom
  stores the data fork.
* CAB `text18`, `win21` (7-Zip rc 2, unblob): both stop at the first bad block (32,768 and 31,072 bytes); firmbom decodes the whole
  member (60,000 and 70,000 bytes, checksum verified).
* RAR symlinks (4 samples): 7-Zip writes the link target text as a file; firmbom records a symlink. `multivolume_single_file.part1/2`
  alone: 7-Zip and unblob write the partial member; firmbom reads the volume set.
* RAR5 `solid_window_history`: unblob (unar) differs from firmbom in all three members; libarchive 3.x agrees on `first.bin` and
  reports a CRC error on `grow.bin`. firmbom's output passes the stored CRC32 of every member (it warns on a mismatch and does not),
  so the fault is the other readers'.
* unblob's extra chunks (`.unknown`, `.padding`, a 46-byte `.rar` of an encrypted-names archive) are carves of bytes firmbom already
  holds inside the container node, not content.

No gap in firmbom. No sample opened by a reference and left closed by firmbom.

## 4. Not done

* The cirrus, rp2040, esp-app and tplink fuzz seeds are one file each; coverage is shallow (6 to 13 thousand execs per handler).
* BLF type-100/101 (CAN FD) object parsing and `ctx.check` pacing were only exercised by the fixtures and the mutation test.
* A larger differential (public LHA/CAB corpora beyond the repository fixtures) was not run; no network downloads were needed.
