# Lane notes: codec, round 7 (u7/codec)

Scope: `codecs/*`, `handlers/cod7_*`, `tests/test_cod7_*`, `tests/fixtures/cod7/*`. Fixture recipes: `tests/fixtures/cod7/README.md`.
Downloads and scratch: `D:\firmbom-work\u7\dl\codec`.

## What was added

| Format | Code | State | Verified against |
|---|---|---|---|
| LZHAM (raw stream, zlib-style header, `LZH0` file written by `lzhamtest`) | `codecs/lzham.py`, `handlers/cod7_lzham.py` (`lzham-lzh0`) | opens: block types sync / compressed / raw / end, all 12 states, rep matches, delta literals, huge matches, partial-state reset, flush codes 1 and 2, dictionaries 2^15..2^29, table update rates 1..20, Adler-32 checked | lzham_codec_devel 1.1 built in WSL: about 60 files (text, ELF, libc, libstdc++ 5 MB, repeated words, zeros, random) with `-m0..m4`, `-d15..d29`, `-h1..h20`, `-x`, `-o`, plus streaming runs with SYNC and FULL flushes and the zlib-style header; every output equals the input. 30 tests |
| Windows `MAM` (`MAM\x04` Prefetch, `MAM\x84` SuperFetch) and multi-block Xpress-Huffman | `codecs/msxca.py` (`xpress_huffman` now takes more than 64 KiB), `handlers/cod7_mam.py` (`windows-mam`) | opens | two Windows-written files from the MIT-licensed SysMainView samples; a 592,924-byte database in ten blocks decodes to its stated size, uses every input byte, and equals dissect.util's independent decoder byte for byte. 9 tests |

### LZHAM details

* No specification exists; the layout was read from the reference decoder. The table update rate is not stored in a stream, so
  `LZH0` tries rate 8 and, when the output is at most 2 MiB, every other rate. Larger files with another rate stay named
  (`lzham-unread`) with the reason. Preset-dictionary streams are not supported.
* Reference bug found: `LZHAM_TABLE_FLUSH` (a sync block with flush code 1) makes the reference compressor write a stream that the
  reference decompressor cannot decode (the compressor never applies `reset_update_rate` to its own state). The decoder here
  mirrors the decompressor (which resets the update rates), so such streams fail in both. The compressed-block flush bit 1 that
  `-o` writes does round-trip and is covered.
* Speed: 5 MB of output in 2 to 3 s for ordinary data, 24 s at update rate 1. Output over 48 MiB is named, not decoded.
* `bench fuzz lzham-lzh0 --seconds 120 --seed 1`: 199 runs (slow: the rate retry), no findings.

### MAM / multi-block Xpress-Huffman

* A multi-block stream is one Huffman block per 64 KiB of output. Each block starts at the input byte where the previous one
  stopped (the 32-bit window's prefetched bits are not rewound, no padding), and its last match may run past the 64 KiB mark.
  This was the missing fact: earlier rounds had no Windows-written stream. The single sample cannot show whether the next block
  ends 64 KiB after the real end of the previous one or at the next multiple of 64 KiB, so both are tried and the result is accepted
  only with the exact output size and all input used.
* `MAM\x84` has four extra bytes after the size (the sample's value reads as a Unix time; meaning not documented; reported as
  `extra`). `MAM\x03` (plain Xpress) has no sample and is not recognised.
* Prefetch output has the `SCCA` signature and its own length field equals the stated size.

### PPMd var. H in 7z (cross-check, no code change)

56 archives written by 7-Zip (p7zip in the `binsbom` distro) with `-m0=PPMd` at orders 2, 4, 6, 8, 16, 32 and memory 1, 16, 64 MB over
GPL text, a binary, 3.6 MB of mixed text, plus multi-file solid and non-solid archives with an empty and a random file: every
member that the extractor emitted has the SHA-256 7-Zip's input had, 0 mismatches (script `D:\firmbom-work\u7\dl\codec\ppmd_diff.py`).

## Hardening found while fuzzing MAM

`bench fuzz windows-mam` did not finish (two runs of 90 s requested ran for more than 25 minutes on the loaded machine with no output and
were killed; the first run led to the two fixes below, the cause of the second is not known and may be the harness with the 592 KB
seed). Replacement: 750 mutated streams (byte changes in both samples, wrong stated sizes up to 256 MiB) through `msxca.xpress_huffman`,
no exception but `CodecError`, slowest 0.31 s.

A truncated multi-block stream read zeros past its end and could keep emitting up to the stated size (up to 256 MiB). `_block` now stops
when the input position passes the data by more than 8 bytes, and a crossing match is never allowed past the total size. The overlapping-match copy (distance shorter than length) is now done by
chunk replication instead of a byte loop (a stated match of hundreds of MB took minutes).

## Not done, and why

* **LZX delta (MSDelta / PA30, cabinet LZX with a reference)**: no public sample found and no producer on Linux; not started.
* **LZS**: still checked only against RFC 1974/2395 hand-built streams. No independent encoder exists in the Debian archive
  and none was found on the web (the `compcol` Rust crate is a second decoder, not a producer). Still "not verified on a real sample".
* **wiring `codecs.msxca` into `wim.py`/`ntfs.py`**: not done; WIM and NTFS-WOF chunks are single blocks and already work.
  The multi-block change does not affect them (calls with `out_size <= 65536` take the old path).

## Downloads (`D:\firmbom-work\u7\dl\codec`)

`github.com/richgel999/lzham_codec_devel` (shallow clone, built in WSL), three sample files and the licence from
`github.com/MathildeVenault/SysMainView` (`Samples/`), `dissect.util` from PyPI (`pylib`, used only for the cross-check).
