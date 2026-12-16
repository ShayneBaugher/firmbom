# Fixtures of the engine round-3 lane (invented content only)

All inputs come from a tar of an invented tree (`etc/acme.conf` 400 generated lines, `bin/run.sh`, `bin/blob.bin`
1500 random bytes), made with GNU tar 1.35.

| file | how it was built |
|---|---|
| `sample.tar` | `tar --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 -cf sample.tar -C tree .` (WSL, Debian) |
| `sample.tar.br.bin` | `brotli -q 9 -c sample.tar > sample.tar.br.bin` (brotli CLI 1.1.0): a bare Brotli stream, no magic |
| `sample.tar.lz4block` | `lz4 -9 -B4 -BI --no-frame-crc sample.tar` (lz4 CLI 1.9.4) gave a frame with one 64 KiB block; the block's own bytes (after the 7-byte frame header and the 4-byte block size, before the end mark) were cut out with a few lines of Python (`fr[11:11+size]`): a bare LZ4 block written by the reference compressor |

Other inputs of `tests/test_eng3_blind.py` (size-prefixed and trailer-checked LZ4, padded and cut Brotli) are built at
run time from `sample.tar` with the `brotli` and `lz4` Python modules.
