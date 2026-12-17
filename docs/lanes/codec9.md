# Lane notes: codec, round 9 (u9/codec)

Scope: `codecs/*`, `handlers/cod9_*`, `tests/test_cod9_*`, `tests/fixtures/cod9/*`. Fixture recipes: `tests/fixtures/cod9/README.md`.
Downloads and scratch: `D:\firmbom-work\u9\dl\codec` (build scripts: `imgdiff\b2.sh`, `b3.sh`, `cow\b.sh`, `cow\gen2.py`).

## What was added

| Format | Code | State | Verified against |
|---|---|---|---|
| imgdiff `IMGDIFF2` (apply) | `codecs/imgdiff.py`; `handlers/cod9_imgdiff.py` (`imgdiff-standalone`, priority 56) | `codecs.imgdiff.apply(patch, old)` rebuilds the new image byte for byte (normal, deflate and raw chunks; deflate chunks are re-deflated with the stated zlib parameters). The handler opens a patch that needs no old image (all raw, or no chunk reads a source) as `image.bin`; any patch that needs a base stays named by `cod4_imgdiff` (the engine has no base to give) | AOSP `applypatch/imgdiff.cpp` and `imgpatch.cpp` (LineageOS `android_bootable_recovery` lineage-21.0) with AOSP `external/bsdiff`, built in WSL against Ubuntu's `android-libbase-dev` and `android-libziparchive-dev`. Patches written by AOSP `imgdiff` (image mode, `-z` zip mode, raw only) and by `imgdiff -z` on pip 24.0 to 24.2 wheels (447 chunks, 216 deflate): `apply` equals AOSP `ApplyImagePatch` output on all five. 4 earlier walk checks of `cod4_imgdiff` (table, offsets, 60-byte deflate body) agree with the real files, so "not verified on a real sample" no longer applies to imgdiff. 9 tests |
| Android COW v2 and v3 (virtual A/B snapshot) | `codecs/cow.py`; `handlers/cod9_cow.py` (`cow-unpack`, priority 56) | replace and zero operations decoded (gzip = zlib stream, brotli, lz4 block, zstd frame; v3 compression factors 4 to 64 KiB, stored-as-is rule, v2 clusters and footer, v3 sequence/resume/table layout with the running-data-offset check) and written as `blocks.simg`, an Android sparse image: carried data is RAW, zero ops are FILL 0, everything else (copy and xor operations read the base; untouched blocks) is DONT_CARE. The sparse reader then opens it (a file system header at a carried block is found). A damaged operation is left out (never guessed) and counted (`cow_unreadable_ops`). Metadata: operations per type, replaced and zero blocks, base blocks, image size in blocks | AOSP `libsnapshot_cow` (CowWriter, CowReader, `ReadData`; LineageOS `android_system_core` lineage-21.0, built with clang in WSL, with two small driver programs `cowmake` and `cowdump`, sources in the fixtures directory). 20 files (v2 and v3, five algorithms, factors 4/16/64 KiB, raw, copy, zero, xor, label operations): every operation's type, block, data length and decoded-data SHA-256 equals AOSP's CowReader output; the sparse image expanded by Android's `simg2img` equals the expected image built from the writer script and equals firmbom's expansion. 19 tests (7 committed fixtures, xz) |

## Details and findings

* imgdiff: a bsdiff patch spans from its `patch_offset` to the next chunk's offset. Python's zlib reproduces AOSP's deflate output
  for the stated level, method, window bits, memory level and strategy in every chunk tested; `apply` would refuse (not return)
  nothing wrong because the patched bytes are checked against the stated lengths, but a zlib build that deflates differently
  would produce different bytes for deflate chunks: only the equality with AOSP's output on this machine's zlib is shown.
* COW v3: the compression factor lives in bits 57-59 of the source word; a replace operation covers `block_size << factor`
  bytes and its blocks are consecutive. An operation whose stored length equals that size is stored uncompressed whatever the
  algorithm (v3). v2 stores per-operation algorithm bytes; gzip and brotli data of a full block is always compressed in v2.
* COW v2 file without a footer (an unfinished snapshot) and files with no replace or zero operation are declined by the new
  probe and named by `cod4_cow` as before. A COW is only the changed blocks of a snapshot: a real VABC COW holds mostly copy ops,
  so `blocks.simg` is mostly DONT_CARE; its value is the replace/zero blocks that exist.
* Not verified on a real device COW: all files come from AOSP's writer, none from a phone (they live in `/data/gsi`, not in
  firmware images).
* Engine cost seen while fuzzing (outside this lane): a 2 MB COW with a damaged header (so no handler matches) costs 10 to 17 s
  in the generic carve (`engine.py::carve`, 12 s in `bytes.find`, plus `salvage/steps.py::try_streams`). Not changed.

## Fuzz

`bench fuzz` was not run (it rebuilds the seed index with a scan of the tuning images; the shared-machine rules forbid it, as in rounds
4 and 7). Replacement, in-process mutation: imgdiff 13,983 mutated patches (byte changes, truncations, damaged table words, zeroed or
0xFF runs) through `imgdiff.apply`: no exception but `CodecError`/`OutputLimit`, slowest 0.08 s. COW: 3,280 mutated files (header,
table and data bytes, truncations) through `parse` and `decode`, plus 82 full `Extractor.scan` runs: no exception.

## Not done, and why

* **LZX delta / MSDelta (PA30)**: no pure-Python or documented decoder exists; the only independent producer and consumer is
  `msdelta.dll` / `UpdateCompression.dll` (Windows only; running binaries from downloads is forbidden and no Windows tool may be
  run here). Searching found only a write-up that calls the Windows API. Not started.
* **LZS**: no independent encoder was found (as in round 7); remains "not verified on a real sample".
* **Courgette**: the format was removed from the Chromium tree; no public layout. Not named.
* **Applying imgdiff or COW operations that need a base**: the engine gives handlers no base image (outside this lane).
  `codecs.imgdiff.apply` and the parsed COW operations are ready for such a hook.
* **Real A/B incrementals**: the GrapheneOS release listing was not searched further; payload operations such as SOURCE_BSDIFF
  and PUFFDIFF still need the base build.

## Downloads (`D:\firmbom-work\u9\dl\codec`)

`LineageOS/android_bootable_recovery` (lineage-21.0), `LineageOS/android_system_core` (lineage-21.0, sparse checkout of
`fs_mgr`), AOSP `platform/external/bsdiff` (googlesource), pip 24.0 and 24.2 wheels (PyPI), Ubuntu packages in WSL
(`android-libbase-dev`, `android-libziparchive-dev`, `libdivsufsort-dev`, `liblz4-dev`, `libzstd-dev`, `libbrotli-dev`, `clang`,
`android-sdk-libsparse-utils`).

## Outside this lane

None required. (Suggestion: the generic carve cost above.)
