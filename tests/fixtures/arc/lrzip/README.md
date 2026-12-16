# lrzip fixtures

Built with lrzip 0.651 (Ubuntu 24.04 archive) in WSL. `acme.tar` is a 20480-byte tar of a small invented tree.

| File | Command | Back end |
|---|---|---|
| `acme.tar.lrz` | `lrzip -L1 -q -o acme.tar.lrz acme.tar` | LZMA |
| `acme-n.tar.lrz` | `lrzip -n ...` | rzip only (stored streams) |
| `acme-b.tar.lrz` | `lrzip -b ...` | bzip2 |
| `acme-g.tar.lrz` | `lrzip -g ...` | gzip |
| `acme-z.tar.lrz` | `lrzip -z ...` | ZPAQ (named, not decoded) |
| `mix.bin.lrz`, `mix-b.bin.lrz` | `lrzip [-b] -q -o mix.bin.lrz mix.bin` | 212000 bytes of random blocks, text and repeats from `random.Random(21)` (long-range matches); SHA-256 of the input is in the test |
