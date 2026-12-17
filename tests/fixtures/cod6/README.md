# Fixtures for the round-6 codec lane

## zpaq/

All made with `zpaq` 7.15 (Debian `zpaq` package, `zpaq a ... -mN`) or with the public-domain reference library `libzpaq` 7.15
(`https://github.com/zpaq/zpaq`) through a 40-line driver that starts one block from a configuration text and writes one
streaming segment per file with a SHA-1 trailer. `manifest.json` has the SHA-256 of every file the reference tool extracts
(`zpaq x`) from each journaling archive, and of the input files for the streaming ones.

Inputs (Python `random.Random(11)`): `in/notes.txt` (60 lines of words), `in/small.txt`, `in/sub/rand.bin` (900 random bytes),
`in/sub/empty.txt` (empty).

| file | made by |
|---|---|
| `z_m0.zpaq` .. `z_m5.zpaq` | `zpaq a z_mN.zpaq in -mN` (0 store, 1-2 LZ77 with a ZPAQL post-processor, 3 BWT + ICM/ISSE, 4 CM chain, 5 the largest chain: cm, icm, isse, match, mix, mix2, sse) |
| `z_versions.zpaq` | three `zpaq a ... -m2` runs: first the tree; then `in/small.txt` extended and `in/extra.txt` added; then `in/sub/rand.bin` deleted. `zpaq x` extracts the last state |
| `s_allcomp.zpaq` | `libzpaq` block from a configuration with all nine component types (const, cm, icm, isse, match, avg, mix2, mix, sse), files `notes.txt small.txt extra.txt` as three named segments (streaming format) |
| `s_pcomp.zpaq` | `libzpaq`, ICM + ISSE model and a `pcomp` post-processor that XORs every byte with 0x55 (expected output is the input XOR 0x55) |
| `s_join.zpaq` | like `s_allcomp` with the second file as a continuation segment (empty name): one file `notes.txt` = notes + small |

## quantum/

CAB files with a Quantum folder (compression type 2). The expected MD5 of every member is what `cabextract` 1.11
(libmspack 0.11) writes, listed in `tests/test_cod6_quantum.py`.

| file | origin |
|---|---|
| `mszip_lzx_qtm.cab`, `cve-2010-2801-qtm-flush.cab` (524159 zero bytes, 16 frames, window 2^18, wraps), `cve-2014-9556-qtm-infinite-loop.cab`, `qtm-max-size-block.cab` | libmspack's test files (`libmspack/test/test_files/cabd`, `cabextract/test/bugs`, https://github.com/kyz/libmspack, LGPL-2.1 test data). The last two are hostile files cabextract reports as damaged; they must stay errors |
| `text18.cab`, `win10.cab`, `win21.cab` | written by `tests/qtm_encoder.py` (a small Quantum encoder written for the tests) from words text and random/zero data, windows 2^18, 2^10 and 2^21; cabextract decodes all three to the input bytes (MD5 equal), so the encoder's streams are judged by libmspack, not by this repository's decoder |