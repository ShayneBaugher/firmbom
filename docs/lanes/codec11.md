# Lane notes: codec, round 11 (u11/codec)

Scope: `codecs/*`, `handlers/cod11_*`, `handlers/cod_frames.py`, `handlers/sevenzip.py`, `tests/test_cod11_*`,
`tests/fixtures/cod11/*`. Fixture recipes: `tests/fixtures/cod11/README.md`. Scratch and big samples:
`D:\firmbom-work\u11\dl\codec` (`s\*.sh|py` scripts, `big\` 4-24 MB patch-from frames, `sz\` 7z samples).

## What was added

| Item | Code | State | Verified against |
|---|---|---|---|
| zstd `--patch-from` frames | `codecs/zstd_patch.py`, `handlers/cod_frames.py` (`Zstd`), `handlers/cod11_zstdpatch.py` | A complete frame with no dictionary id whose blocks do not decode alone is told from a damaged one by decoding it against a zero "reference" as long as its window: a frame that wanted a reference runs through every block (sequence offsets only index history) and fails at most on the content checksum; a damaged frame fails in a block. Such a frame is **named** (`zstd-patch-frame` leaf, warning with window, content size, checksum flag, and why not opened) and **opened** when a file beside the input (engine `sibling_pattern`, plain files, at most 16 tried, nearest names first) decodes it with the content checksum agreeing. A frame without a checksum is never opened (no candidate can be proved). Frames over 256 MiB, windows over 128 MiB: not tested (stay `data`) | The zstd 1.5.5 CLI wrote 5 frames (default, `--long=27 -19`, `wlog=18`, `--no-check`, `--no-content-size` so the header has a window descriptor) and read each back with `zstd -d --patch-from`; firmbom's output equals the original (SHA-256). Also larger frames in `dl\big` (4 MB reference, 6-24 MB outputs, single-segment, window-descriptor, `-19 --long=30`): all open, 0.7-1.6 s. 20 tests (`tests/test_cod11_zstdpatch.py`) |
| zstd patch frame whose reference is a sibling *member* | `cod11_zstdpatch.join_entries` | Same decode against the other members of the same directory of an archive or file system; the decoded file is added as `X` for `X.zst`. **Not wired into the engine**: `Engine._sibling_entries` (engine.py, outside this lane) must list it (`("zstd patch-from", cod11_zstdpatch.join_entries)`) | Unit tests with a `BlobStore` and `Entry` lists (reference found among others; none; reference in another directory; output over the budget) |
| 7z coders listed filter-after-compressor | `handlers/sevenzip.py` (`_staged_decoder`, `_is_filter`) | `7z a -m0=LZMA -m1=BCJ` applies the filter to the compressed stream, so decoding runs the filter over the pack stream first, then the compressor. The staged decoder now accepts a filter as the first decoding stage (the pack stream is gathered and filtered, then the other stages run). BCJ/ARM/PPC/SPARC, Delta, ARM64, Swap2/4 before LZMA, LZMA2, PPMd, BZip2, Deflate, Copy; three-coder chains | 7-Zip 23.01 wrote 8 archives with such chains for the fixtures and 14 more in `dl\sz` (also `-m0=LZMA2 -m1=ARM`, `PPC`, `SPARC`, `ARM64`, two files per archive); `7z t` accepts each; firmbom's extracted files equal the originals (SHA-256) with no warning. 13 tests (`tests/test_cod11_sevenzip.py`) |
| Xpress-Huffman cooperative check | `codecs/msxca.py` (`xpress_huffman(..., check=None)`, `_block`), `handlers/cod7_mam.py` | `check` is called at the start of each block and every 16,384 symbols; no output change | The existing independent-decoder hashes (`test_cod7_mam.py`, `test_cod4_msxca.py`) still hold; tests show the call counts, that a raising check stops the decode in block 1, 3, 9, and that the handler passes `ctx.check` (`tests/test_cod11_msxca.py`, 8 tests) |

| CHM (ITSF) | `handlers/cod11_chm.py` (`chm`), `codecs/lzx_chm.py` | **Opened**: ITSF v2/v3 header, ITSP directory, PMGL listing chunks (PMGI skipped), section 0 files at their offsets, section 1 files out of the `MSCompressed` LZX stream (window and reset interval from `ControlData`, segment offsets from the `ResetTable`). The decoder is an LZX variant of the CAB one (reuses `extract/lzx.py` Huffman/bit helpers; own frame loop): per-reset-interval segments with fresh state (registers, length tables, E8 header) and a window that carries across; matches may cross a frame end; the last frame is coded whole. Accepted only when the stated length is reached, every segment is used up to its last 16-bit word and no block runs across a reset. The system's own `::` entries are not added; `#SYSTEM`, `#STRINGS`, `$OBJINST` etc. are. A directory that stops early is warned with the entries read; another transform (encryption) or an unreadable control/reset table is warned and the stored files still open | `chmcmd` (Free Pascal 3.2.2) wrote the sample CHMs (fixture `small.chm`, 50 KB, and a 155 KB one with 850 KB of content and 14 reset segments in `dl\chm`); libchm's `extract_chmLib` listed the member hashes and 7-Zip 23.01 read the same archives: every firmbom file equals the original (SHA-256). 8 tests (`tests/test_cod11_chm.py`). In-process mutation (400 mutated files in four modes, fixed seed): no exception other than the handled ones, slowest 0.21 s. The libmspack test files (`test/test_files/chmd/*.chm`, 22 hand-built hostile files) were scanned: no crash or hang, 7 of them open with warnings, the rest are `data` (header fields out of range) |
| KWAJ, QBasic `SZ` | not started | **No producer**: Ubuntu has no KWAJ or `SZ` compressor (`msexpand`/libmspack only decompress; Microsoft's `COMPRESS.EXE` is a Windows binary, not to be run). Nothing to verify against, so no handler | |

## Fixed on the way

* `lzx_chm` raises when a match runs past the end of its block. The cabinet decoder (`extract/lzx.py`, outside this lane) keeps
  decoding forever on that input (`remaining` goes negative, neither loop condition holds again); a damaged CAB with LZX data
  could hang a worker until the wall-clock limit. Report for the owner of `extract/lzx.py`.

## Still closed, and why

* **CHM E8 translation**: a stream header with the Intel E8 flag set is decoded with absolute frame positions (libmspack's
  reading); chmlib resets the position at every reset interval. The sample producer writes the flag as 0, so this is **not verified
  on a real sample**. CHM has no checksum: damage that keeps the structure valid (a flipped literal bit) is not caught.
* Encrypted CHM (a transform other than LZX) and CHM files whose `MSCompressed` section is unreadable: stored files open, the rest
  is warned.

* A patch-from frame whose first blocks do not touch the reference decodes alone, so the probe takes it as an ordinary frame and a
  later block failure ends the output with "frame N damaged" (as before); it is not recognised as needing a reference.
* A patch-from frame beside several files that all fail the checksum, or with the reference missing, stays named.
* The member hook above is not called by the engine yet (outside scope).

## Downloads

None for items 1-3 (all reference tools are Ubuntu packages in WSL: `zstd` 1.5.5, `7z` 23.01).
