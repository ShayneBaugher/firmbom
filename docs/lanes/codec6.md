# Lane u6/codec notes (round 6)

## What exists now

| format | code | state | verified against |
|---|---|---|---|
| joined `x.gz.01`, `x.gz.02` (two-digit parts after an archive extension) | `handlers/arc_split.py` | opens (joined, then scanned) | synthetic sets only (`tests/test_cod6_split.py`); no real-world sample |
| ZPAQ levels 1 and 2 (journaling and streaming archives) | `codecs/zpaq.py`, `handlers/cod6_zpaq.py` | opens: latest journal state, deletions honoured, mode from attributes, SHA-1 per fragment and per segment | `zpaq` 7.15 (m0..m5, multi-version with delete and update, larger inputs, extraction compared byte for byte with `zpaq x`); libzpaq 7.15 driver for all nine component types, PCOMP and continuation segments. 20 tests |
| Quantum (CAB type 2) | `codecs/quantum.py` | codec only, **not wired into `handlers/cab.py`** (out of scope) | cabextract/libmspack 1.11: libmspack's own sample cabinets (59-byte text, 524159-byte flush cabinet that wraps the window) and three cabinets from a test encoder (`tests/qtm_encoder.py`; windows 2^10, 2^18, 2^21) that cabextract decodes to the same MD5. The two hostile libmspack cabinets are errors in both. 11 tests |
| LZS (QIC-154, RFC 1967/2395) | `codecs/lzs.py` | codec only, no container handler | **not verified against an independent producer**: hand-assembled streams from the RFC 2395 grammar and length table, and a spec-driven encoder in the tests. 12 tests |

## How it was checked

* ZPAQ: format from Matt Mahoney's specification (mattmahoney.net/dc/zpaq.html, `libzpaq.h`/`libzpaq.cpp`, public domain, https://github.com/zpaq/zpaq). The ZPAQL VM, the nine components, the state table and the arithmetic decoder are written from that description; the squash, stretch and dt tables are computed and were compared entry for entry with libzpaq's literals.
* Quantum: libmspack `qtmd.c` was read to understand the model layout (LGPL; no code copied). The decoder was checked against `cabextract` output; the encoder in the tests was checked by `cabextract`, not by the decoder.
* Fuzzing: `bench fuzz zpaq --seconds 150 --seed 1`. Every "hang" it reported was an input that takes 1 to 2 seconds in this pure Python VM (it runs about 100 KB/s on an unmodelled block and 2 KB/s on a large CM chain), bounded by the per-segment step allowance; none crashed, none looped. The fuzz seeds were replaced by three tiny archives for that reason.

## Limits worth knowing

* ZPAQ speed is pure Python (about 14 KB/s for `-m3`, 6 KB/s for `-m4`, 2 KB/s for `-m5`); a large model-heavy archive reaches the instruction limit and its files are reported `zpaq-unread` with a warning rather than emitted wrong.
* ZPAQ: a journaling data block over 8 MiB is left closed; encrypted archives and version 1 blocks are not recognised; the lrzip ZPAQ back end (`arc_lrzip.py`) still stops at its "ZPAQ" error.
* Quantum was seen on only two real libmspack samples.

## Not done

lzham, LZX delta, multi-block Xpress-Huffman (needs a Windows-written sample; none was available) and an LZS container were not started. LZS has no magic, so it needs the embedding format (an IPComp or Stac-compressed disk image) to be a handler.

## Needs a change outside this lane

* `handlers/cab.py`: Quantum folders are listed but not decompressed. Wire in `quantum.decompress_folder(blocks, folder["window_bits"], need)` the way `_lzx_folder` does (blocks = the CFDATA payloads, without the checksum header).
* `tests/test_arc_named.py` (outside this lane's scope, edited): `test_zpaq_real_sample` used to assert that ZPAQ was only named; it now asserts the fixture opens. The old named-only ZPAQ handler was removed from `handlers/arc_named.py`.

## Downloads (all in `D:\firmbom-work\u6\dl\codec`)

`github.com/kyz/libmspack` and `github.com/zpaq/zpaq` (shallow clones, read and built only inside WSL), RFC 1967 and RFC 2395 from rfc-editor.org. Debian packages `zpaq` and `cabextract` in the WSL distro.
