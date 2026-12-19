# Lane notes: codec, round 15 (u15/codec)

Scope: `codecs/*`, `handlers/cod15_*`, `cod_xz.py`, `cod_frames.py`, `cod11_zstdpatch.py`, `archive*`, `tests/test_cod15_*`,
`tests/fixtures/cod15/*`. Scratch and reference data: `D:\firmbom-work\u15\dl\codec` (`s\` generators and verifiers: `genx.py` xz chains,
`genz.py` zstd dictionaries, `genl.py` lz4, `genzip.py` zip edge cases, `genp.py`/`genp2.py` PPMd, `genh.py` HTTP, `genw*.py` WOFF2, `mk15.py`
the fixture writer; `v1`..`v11` variant sets; `fuzz\`). Recipes of the committed fixtures: `tests/fixtures/cod15/README.md`.
Producers (WSL, Ubuntu 24.04): xz 5.4.5, zstd 1.5.5, lz4 1.9.4, 7-Zip 23.01, Info-ZIP zip 3.0, python 3.12 `zipfile`/`brotli` 1.1/`zstandard`
0.22, curl, python `http.server`, `woff2` 1.0.2 (`woff2_compress`, `woff2_decompress`), fontTools 4.46. Nothing was built from a downloaded source
tree; nothing was downloaded.

## What was added

| Item | Code | State | Verified against |
|---|---|---|---|
| xz chain with ARM64 (or RISC-V) after other filters: `xz --delta=dist=N --arm64 --lzma2` | `handlers/cod_xz.py::_chain`, `handlers/cod15_xzchain.py` (streaming Delta decoder) | **Opened**. Before: `data`, silently. The own filter may now sit anywhere before LZMA2; filters listed before it must be Delta (run here after the own filter), those after it go to liblzma with LZMA2. Chains with another branch filter before it (`--x86 --delta --arm64`) and two own filters stay closed (named in the error, file stays `data`) | xz 5.4.5 wrote delta distances 1, 2, 3, 4, 256, check types CRC32, CRC64, SHA-256, one block and several blocks (`--block-size`), multithreaded (`-T2`): all 10 variants equal the source; `[arm64, delta]` and `[arm64, x86]` (already worked) equal too; the Delta decoder equals liblzma's on 5 distances in any chunking |
| zstd frame that needs a dictionary: named id, or written with `--no-dictID` | `handlers/cod15_zstddict.py`, `cod_frames.py::Zstd` (`needs_dictionary`), `cod11_zstdpatch.py::_dictionary_members` | **Opened** when a sibling file is the dictionary: a lone input uses the plain files beside it (engine's `sibling_pattern`), an archive member uses the other members of its directory. A formatted dictionary (`0xEC30A437`) is chosen by id; a frame with no id and a content checksum is tried against each formatted dictionary and then up to 16 other files as raw content, and accepted only when the decoder (content checksum included) accepts the whole frame. A complete checksummed frame that does not decode alone and finds no dictionary is **named, closed**: leaf `zstd-dictionary-frame` with window, content size and the reason; a frame with no id and no checksum cannot be proved and stays `data` | zstd 1.5.5 `--train` dictionary (8 KB) and a 20 KB raw dictionary, frames written with `-D`, `-D --no-dictID`, `-D raw --no-dictID`, `-19`, `-T2 --long=20`, 560 KB input; wrong file beside the frame, no file beside it, `--no-check` |
| lz4 legacy stream and frame stream in one file (either order, several, with skippable frames) | `handlers/cod15_lz4mixed.py` (`lz4-mixed`, priority 61) | **Opened as one member** (what `lz4 -d` writes). Takes only a file that holds at least one legacy stream and at least one frame, walks the chain by the stated lengths, decodes legacy blocks with `lz4.block` and frames with the round-1 frame decoder (checksums checked). Before: first element decoded, the rest carved as a second member with a gap warning. Files with legacy streams only or frames only stay with the round-1 handlers | `lz4 -d` of seven files written with lz4 1.9.4 (legacy then frame, frame then legacy, three-part chains, skippable frame between, junk after): output SHA-256 equal in all; a frame cut in half keeps the first stream and warns |
| lzma-alone, size known and end marker present | `handlers/cod15_lzmaeopm.py` (`lzma-known-eopm`, priority 21, fmt `lzma`) | **Opened**. Python's `FORMAT_ALONE` with liblzma older than 5.4 (the Windows builds) reports "Corrupt input data" for it while xz 5.4.5 decodes it, so the same file opened on one machine only. The handler takes only what the stock decoder refuses, decodes the payload with the raw LZMA1 decoder and accepts it when the length equals the header's size | xz 5.4.5 `--format=lzma` stream with its size field patched, with and without trailing junk (`xz -d` equal); size + 1 is refused (`xz -d`: "Compressed data is corrupt") |
| zip archive comment containing an end-record signature | `handlers/archives.py::_end_record_window` | **Fixed**: python's `zipfile` takes the last `PK 05 06` of the final 64 KiB, so such a comment hid the real record and the archive listed no member. The window is cut to the record whose comment length reaches the end of the data when several candidates exist | 7-Zip lists the file (`7z t`); Info-ZIP `unzip` is fooled too |
| PPMd var.I (zip method 98) speed | `codecs/ppmd8.py` | **Faster, output identical**: prefix sums and `bisect` for the frequency scans (`itertools.accumulate`/`compress`), `bytes.index` for the symbol searches, one range-coder call for decode + normalise, the 256-byte mask only when a symbol escapes. 300 KB of ELF: 13.9 s to 9.7 s (21.6 to 30.9 KB/s) | 7-Zip 23.01 `-mm=PPMd` with orders 2-32, 1 MB to 64 MB models, `-mx1`/`-mx9`, text/ELF/random/zeros/empty members: every member equal (CRC-32 and SHA-256); 900 KB of libc at order 2, 8 and 16 with a 1 MB model (restarts and cut-offs) equal; `tests/test_cod5_ppmd8.py`, `tests/test_ppmd.py` pass |
| HTTP response saved to a file | `handlers/cod15_http.py` (`http-response`, fmt `http`) | **Opened** to the decoded body: status line + headers + body, Content-Length, chunked transfer coding (trailers), content codings `gzip`, `deflate`, `br`, `zstd`, `identity` and stacks of them; a coding that is not decoded is named and the body kept. Needs a body-describing header so a log line is not taken. Status, content type and codings go to the metadata | python `http.server` + `curl -si --raw` (HTTP/1.1) with a 270 KB body coded by python `brotli`/`gzip`/`zlib`/`zstandard`, with Content-Length and chunked: all 12 equal |
| WOFF2 web fonts | `handlers/cod15_woff2.py` (`woff2`) | **Opened**: directory read, the Brotli block decoded (its length must equal the sum of the directory's lengths), one member per table; transformed tables (glyf, loca; hmtx when the encoder transforms it) keep the name `<tag>.transformed` and are not rebuilt into a font; metadata block as `metadata.xml`; collections named and closed | `woff2_compress` 1.0.2 and fontTools 4.46's writer (a second encoder) on subsets of two fonts and on three full fonts (77 to 259 KB): every untransformed table equals the source font's table byte for byte, except `head`, whose checksum adjustment and flags bit 11 the encoders change by design (checked with those bytes masked); the 63 known-tag names equal fontTools' `woff2KnownTags` |

## Zip survey (no defect except the comment case)

Info-ZIP zip (stored, -9, -X, -fz, bzip2, streamed to a pipe), 7-Zip 23.01 (Deflate, Deflate64, Copy, PPMd, LZMA, BZip2), python `zipfile`
(streamed to a non-seekable file with data descriptors, with and without `force_zip64`, stored/deflate/bzip2/lzma, 66,000 entries so the
central directory count overflows 16 bits, prefix junk, empty archive), and hand-written archives (data descriptor without the signature, with
8-byte sizes): every member equal. The 66,000-entry archive takes 21 s (cost of 66,000 nodes, not of the format).

## Still closed, and why

* **RAR 4**: no producer in the Ubuntu archive (`rar` 7 writes RAR5 only; `unrar` only reads). Not started.
* **Chains with a branch filter before `--delta --arm64`** (`xz --x86 --delta --arm64`): no sample seen in the wild; the arrangement needs the other
  branch decoders in Python. Named in the error, the file stays `data`.
* **zstd frames with no dictionary id and no checksum** (`--no-dictID --no-check`): nothing proves a candidate dictionary, so none is tried.
  Frames after the first of a concatenated file that need the dictionary are not retried (the first frame's dictionary is used for it only).
* **WOFF2 glyf/loca/hmtx rebuild** (the sfnt itself): not done; `woff2_decompress` is the reference if it is wanted. Collections stay named.
* **PPMd speed**: 31 KB/s is the ceiling of this approach; the remaining time is in the model update (`update_model`, `create_successors`,
  `rescale`), which is pointer-chasing over one `bytearray`. 7z's PPMd7 (`extract/ppmd7.py`) is outside this lane's scope and was not touched.
* **HTTP**: HTTP/2 and HTTP/0.9 captures, multipart bodies and `Content-Range` partial responses are not opened as responses.

## Found, outside this lane's scope (report)

* `extract/ppmd7.py` (7z PPMd, RAR) has the same loops as `ppmd8.py` (symbol scans, per-symbol mask) and would gain the same 30 %.
* The RAR5 solid-archive defect found in round 12 (empty first file, `handlers/rar.py::_read_member`, one-line fix) is still open.

## Fuzz

`python -m bench fuzz <handler> --seconds 100 --seed 1 --out D:\firmbom-work\u15\dl\codec\fuzz`: `lz4-mixed` 70,097 executions, `lzma-known-eopm` 12,642,
`http-response` 14,808, `woff2` 45,445, `zstd` (with the dictionary path) 31,361: no findings. `xz` chain and `ppmd8` changes are covered by the
variant sets above and the existing tests (the `xz` and `zip` handlers were fuzzed in earlier rounds).

## Tests

`tests/test_cod15_codec.py`: 67 tests (xz chains, Delta decoder, zstd dictionaries for a lone input and for archive members, lz4 mixed, lzma
known size, zip variants, PPMd, HTTP, WOFF2). Also run and passing: `test_size_ratchet`, `test_architecture`, `test_cod14_codec`, `test_cod5_ppmd8`,
`test_ppmd`, `test_cod_frames`, `test_cod11_zstdpatch` (one assertion of the latter updated: a complete checksummed frame of random blocks may now
match as a needs-dictionary frame, but never as a patch frame).
