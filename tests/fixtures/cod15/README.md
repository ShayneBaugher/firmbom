# Fixtures for tests/test_cod15_codec.py

Written by their own producers in WSL (Ubuntu 24.04) by `mk15.py` (kept with the lane scratch data,
`D:\firmbom-work\u15\dl\codec\s`). `expect.json` holds the SHA-256 of each expected stream (`stream`).

| File | Producer and command |
|---|---|
| `xz-delta2-arm64.xz` | xz 5.4.5 `--delta=dist=2 --arm64 --lzma2` of 20,000 bytes of random AArch64-like words (BL and ADRP) |
| `xz-delta4-arm64-crc64.xz` | `--check=crc64 --delta=dist=4 --arm64 --lzma2` |
| `xz-delta1-arm64-sha256-blocks.xz` | `--check=sha256 --block-size=6000 --delta=dist=1 --arm64 --lzma2` (4 blocks) |
| `xz-arm64-delta3.xz` | `--arm64 --delta=dist=3 --lzma2` (the order that already worked) |
