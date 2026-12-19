# Fixtures for tests/test_cod15_codec.py

Written by their own producers in WSL (Ubuntu 24.04) by `mk15.py` (kept with the lane scratch data,
`D:\firmbom-work\u15\dl\codec\s`). `expect.json` holds the SHA-256 of each expected stream (`stream`).

| File | Producer and command |
|---|---|
| `xz-delta2-arm64.xz` | xz 5.4.5 `--delta=dist=2 --arm64 --lzma2` of 20,000 bytes of random AArch64-like words (BL and ADRP) |
| `xz-delta4-arm64-crc64.xz` | `--check=crc64 --delta=dist=4 --arm64 --lzma2` |
| `xz-delta1-arm64-sha256-blocks.xz` | `--check=sha256 --block-size=6000 --delta=dist=1 --arm64 --lzma2` (4 blocks) |
| `xz-arm64-delta3.xz` | `--arm64 --delta=dist=3 --lzma2` (the order that already worked) |

| `zdict-id/id.zst` | zstd 1.5.5 `-D trained.dict` (a `zstd --train` dictionary, 8 KB, 300 samples of random words); `trained.dict` beside it |
| `zdict-noid/noid.zst` | `-D trained.dict --no-dictID` |
| `zdict-raw/raw-noid.zst` | `-D raw.dict --no-dictID` (`raw.dict` is 20 KB of plain text: a raw-content dictionary) |
| `zdict-none/nodict-beside.zst` | as `zdict-noid`, the dictionary not shipped (only an unrelated `readme.txt`) |
| `zdict-wrong/id-wrongdict.zst` | `-D trained.dict`, with `other.dict` (the raw one) beside it instead |
| `zdict-nocheck/nocheck.zst` | `-D raw.dict --no-dictID --no-check` (nothing can prove a dictionary) |
| `lz4-legacy-frame.lz4` | lz4 1.9.4: `lz4 -l` stream followed by an `lz4 -9` frame (`lz4 -d` writes both as one stream) |
| `lz4-frame-legacy.lz4`, `lz4-legacy-frame-legacy.lz4`, `lz4-frame-frame-legacy.lz4` | the same pieces in other orders (frames: `-9`, `-1 -BD --no-frame-crc`; legacy: `-l`, `-l -9`) |
| `lz4-legacy-skip-frame.lz4` | legacy stream, a skippable frame (`0x184D2A55`), a frame |
| `lz4-legacy-frame-tail.lz4`, `lz4-legacy-frame-cut.lz4` | 20 junk bytes after the frame; the frame cut in half |

`expect.json` keys for the `zdict-*` files are not listed (the source SHA is in the test); the lz4 and xz files are in it.
Dictionary recipe: `zstd --train -o trained.dict --maxdict=8192 s0..s299` (each sample 60 random words of a 300-word vocabulary).

| `zip-py-comment-fake-eocd.zip` | python 3.12 `zipfile` with an archive comment that contains an end-record signature (`PK\x05\x06` and 18 zero bytes): zipfile used the one in the comment and listed no member; 7z t accepts the file, Info-ZIP unzip reports it empty too |
| `zip-hand-desc-nosig.zip`, `zip-hand-desc-zip64-sizes.zip` | written by hand (no producer writes them): deflated and stored members with a data descriptor without the optional signature; a descriptor with 8-byte sizes (members read by `unzip -p` / `7z x` in WSL, SHA-256 equal) |
| `zip-py-stream-zip64.zip`, `zip-py-stream-zip64-stored.zip` | python `zipfile` writing to a non-seekable stream with `force_zip64`: data descriptors with 8-byte sizes, zip64 extra fields in the local headers |
| `lzma-known-eopm.lzma`, `lzma-known-eopm-junk.lzma`, `lzma-known-eopm-wrongsize.lzma` | `xz --format=lzma` (unknown size + end marker) with the 8-byte size field patched to the real size (also with 8 junk bytes after, and with size + 1); `xz -dc` decodes the first two and calls the third corrupt |
| `zip-7z-ppmd-o6.zip` | 7-Zip 23.01 `a -tzip -mm=PPMd:o=6:mem=4m` of 50,000 bytes of an ELF and 1,500 text lines (PPMd var.I, zip method 98) |
| `http-*.http` | `curl -s -i --raw` against a python `http.server` (HTTP/1.1) that serves a 270 KB text body with Content-Encoding `br`, `gzip`, `deflate`, `zstd`, `gzip, br` or none, with Content-Length or chunked transfer coding (the body is 6,000 lines; coded by the python `brotli` 1.1, `gzip`, `zlib` and `zstandard` modules) |
| `woff2-lato-sub.woff2`, `woff2-dejavu-sub.woff2` | `woff2_compress` (Ubuntu `woff2` 1.0.2) of a fontTools 4.46 subset (text "Firmware 1.2.3 ABCabc", kern feature, all name ids) of Lato Medium and DejaVu Sans (Ubuntu font packages) |
| `woff2-*-ft.woff2` | the same subsets written by fontTools (`flavor = "woff2"`, the python `brotli` module); `expect.json` holds the SHA-256 of every table of the source font except glyf and loca (stored transformed), the head table with its checksum adjustment and flags bit 11 masked |
