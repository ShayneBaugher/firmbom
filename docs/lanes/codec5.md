# Lane notes: codec, round 5

Branch `u5/codec`. Scope: `src/firmbom/extract/codecs/*`, `handlers/cod5_*`, `cod4_*`, `cod_*`, `arc_*`, `tests/test_cod5_*`,
`tests/fixtures/cod5/*`. Fixture recipes: `tests/fixtures/cod5/README.md`. Downloads and scratch: `D:\firmbom-work\u5\dl\codec`.

## What was added

| Format | Result | Verified how |
|---|---|---|
| zip method 98, PPMd var. I (`codecs/ppmd8.py`, wired in `cod_zipmethods.py`) | opened: restore methods 0 (restart) and 1 (cut-off), orders 2-16, model up to 64 MiB; members above 8 MiB are named (pure Python runs ~50 KB/s); restore method 2 (freeze) named; every member's size and CRC-32 checked | 7-Zip 23.01 wrote 9 archives (orders 2/6/8/10/16, both restore methods, inputs that overflow the 1 MiB model so restart, cut-off and the allocator's glue pass all ran) and a 1.5 MB text with a 16 MiB model; all decode to the stored CRC-32 |
| aPLib raw stream (`codecs/aplib.py`) and the `AP32` container (`handlers/cod5_aplib.py`) | stream decoder verified against apultra (9 inputs: runs, text, random, offsets over 32000, repeat matches; every code of the format used); container opened when the stream decodes to exactly the stated original size and ends at exactly the stated packed size (the last byte is the end code); the two stored CRC-32 values are compared with zlib's CRC-32, a difference only warns | stream: apultra output; `AP32` header: **not verified on a real sample** (layout from the aPLib documentation). `bench fuzz aplib-ap32 --seconds 60 --seed 1` (own seeds): 5157 runs, no findings |
