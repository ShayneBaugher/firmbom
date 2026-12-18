# Fixtures of lane fs10

## ext4 inline data and bigalloc

`ext4_*.img.xz` are written by `mkinline.sh OUTDIR` (e2fsprogs 1.47 `mkfs.ext4 -q -F -O ^has_journal ...`, the WSL2 Linux
6.18 kernel's ext4 driver through a loop mount, a source tree built by `mktree.py`-style shell lines inside the script).
`ext4_expect.json` holds the SHA-256 of every file and the link targets, taken from the kernel's mount (`mktree.py manifest`),
never from firmbom. Images were compressed with Python `lzma` (preset 9|EXTREME).

| image | mkfs options | size |
|---|---|---|
| `ext4_inline` | `-O inline_data` (4 KiB blocks, 256-byte inodes) | 4 MiB |
| `ext4_inline_1k` | `-O inline_data -b 1024` | 4 MiB |
| `ext4_bigalloc` | `-O bigalloc -C 16384` | 8 MiB |
| `ext4_bigalloc_inline` | `-O bigalloc,inline_data -C 8192` | 8 MiB |
| `ext4_bigalloc_1k` | `-O bigalloc -b 1024 -C 8192` (named closed) | 8 MiB |

The tree has directories held in `i_block` (2 entries), directories that spill into the `system.data` attribute (6 entries),
directories too wide to be inline (14 entries), files of 60, 61, 100, 160, 5000 and 60000 bytes and a short and a 90-byte
symlink.
