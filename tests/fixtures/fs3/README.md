# fs3 fixtures (round 3, file systems)

All fixtures are small (each < 300 KB). Source trees contain invented names only.

## squashfs 1.0 (`tests/test_squashfs_v1.py`)

Writer: the squashfs 1.3r3 `mksquashfs` (https://sourceforge.net/projects/squashfs/files/squashfs/squashfs1.3r3/),
the last 1.x release, built in WSL (Ubuntu 24.04) as a **32-bit** program (`gcc -m32 -fcommon -w -fgnu89-inline
-include sys/sysmacros.h`; two chained casts-as-lvalues in `mksquashfs.c` were split in two statements): the 1.x
structures carry a `time_t`, which is 4 bytes in a real 1.0 image. Build and run scripts: `D:\firmbom-work\u3\dl\fs\sh\build1.sh`
and `mksq1_small.sh` (not committed).

| file | command |
|---|---|
| `sq1_le.sqsh` | `mksquashfs tree out -noappend -le` |
| `sq1_be.sqsh` | `mksquashfs tree out -noappend -be` |
| `sq1_be_check.sqsh` | `mksquashfs tree out -noappend -be -check_data` (metadata blocks carry the 0xff marker byte) |
| `sq1_le_plain.sqsh` | `mksquashfs tree out -noappend -le -noI -noD` (uncompressed inode/directory tables and data) |
| `sq1_manifest.txt` | `path kind mode (octal) target-or-sha256` of the source tree, made from the tree itself (not from firmbom) |

The tree has 345 entries: nested directories, a 300-entry directory (more than one directory header), files of 0, 1,
32768, 40000 and 73000 bytes (stored and compressed blocks, an incompressible tail block), three symlinks (one of 200
bytes), a character and a block device, a FIFO and a socket.

`sq1_real_le.bin`, `sq1_real_be.bin`: two 4096-byte version 1.0 images (three files `apple.txt`, `banana.txt`,
`cherry.txt`), copied unchanged from the MIT-licensed onekey-sec/unblob repository
(`tests/integration/filesystem/squashfs/squashfs_v1/*/__input__`). They were written by someone else's tool, which makes
them the independent check of the layout; the expected file hashes in the test come from that repository's own
`__output__` directories.
