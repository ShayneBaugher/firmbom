# auto13 MDF 4 fixtures

All `.mf4` files are written by `gen_mdf.py` in this directory (`python gen_mdf.py <outdir>`; python 3 only, a hand-written
writer of the ASAM MDF 4.1 block layout with 2 or 3 channel groups of 10-byte records: master channel float64 and one
uint16 channel). `VARIANTS` in the script names how each file differs:

| file | what it is |
|---|---|
| `plain.mf4` | two data groups, one `##DT` block each |
| `split.mf4` | the same data in 64-record `##DT` blocks listed by a `##DL` block |
| `deflate.mf4` | `##DZ` deflate blocks under `##HL` + `##DL` |
| `transposed.mf4` | `##DZ` transposed-deflate blocks (record size as the parameter) |
| `unsorted.mf4` | one data group, record id size 1, three channel groups interleaved |
| `unsorted_dzt.mf4` | the same, in transposed-deflate blocks |
| `unfin_dt.mf4` | `id_unfin_flags` 0x5: channel group counts zero, the last `##DT` has only its header as length and its data run to the end of the file |

`asammdf_readback.json` is what asammdf 8.8.35 (the independent reader, in WSL) prints for every file: cycles per group,
sample counts, sums of the value channel, start time, comment and file history (`mdfread.py` in this directory, run with the asammdf venv; it opens each
file with `MDF(path)` and reads the `Value*` channel of each group). For `unfin_dt.mf4` asammdf repairs the file while
opening it and reports 300 and 120 records. A variant with unfinalized `##DL` lists (flag 0x10) was tried: asammdf did not
read it back consistently, so it is not a fixture and the flag is only reported by firmbom.

