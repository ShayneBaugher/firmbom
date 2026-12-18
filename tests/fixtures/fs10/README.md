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

## ext3 volume not unmounted (block-mapped journal)

`unc3s.img.xz` (4 MiB, 1 KiB blocks): `smalltree.sh` builds the source tree on the host, then `mkuncl.sh unc3s -t ext3 -b 1024`
(env `SRC=<tree> SIZE=4M`) runs `mke2fs -t ext3`, lets the Ubuntu 6.8 kernel (QEMU/TCG) mount it, untar the tree, write
`late.txt` and a 4 KiB `fsyncme` with `conv=fsync` (a journal commit without a checkpoint) and power off without unmounting.
`ext3_unclean_expect.json` is the manifest of the same tree plus those two files, taken from the source (`mktree.py manifest`).
The journal of an ext3 volume is block-mapped; before this lane its replay failed ("journal superblock magic is wrong").

## BFS (SCO UnixWare boot file system)

`bfs_a.img.xz` (`mkfs.bfs -N 48 -V vol -F fsn IMG 8192`, util-linux 2.39) and `bfs_b.img.xz` (`mkfs.bfs -N 200 IMG 8192`), 4 MiB each,
populated by the Ubuntu 6.8 kernel's `bfs` module in QEMU/TCG (`mkvm.sh NAME bfs 4M "<mkfs command>" fs/bfs/bfs defaults TREE`,
tree from `bfstree.sh`: 14 files of 0 to 33,333 bytes, 25 small text files, 14-character and 1-character names; BFS holds only a
root directory and names of up to 14 bytes). `bfs_expect.json` is the manifest of the source tree (`mktree.py manifest` of the
unpacked tar), not firmbom's view.

## GFS2 and OCFS2 (named, not opened)

`gfs2_{a,b}_head.bin.xz` are the first 70,000 bytes of 96 MiB volumes made by `mkclus.sh` (gfs2-utils 3.5:
`mkfs.gfs2 -O -q -p lock_nolock -j 1 -t acme:vol1` and `... -b 1024`); `ocfs2_{1024,4096}_head.bin.xz` are the first 16 and 32 KiB of
64 MiB volumes (ocfs2-tools 1.8.7: `mkfs.ocfs2 -F -q -M local -N 1 -b {1024,4096} -C 4096 -L acmevol`). Only the superblock area
is kept: the probes read nothing else. HPFS and VxFS have no writer here; their tests build the superblock from the kernel headers
(not verified on a real volume).

## F2FS with lzo-rle compression

`f2fs_lzorle.img.xz` (64 MiB): `rletree.sh` builds the source tree (all-zero file, repeated text, mixed random and zero runs, a
sparse file with a 1.5 MB hole, random data); `mkvm.sh f2fs_rle f2fs 64M "mkfs.f2fs -q -f -O extra_attr,compression IMG"
"crypto/crc32_generic lib/lz4/lz4_compress lib/lz4/lz4hc_compress fs/f2fs/f2fs"
"compress_algorithm=lzo-rle,compress_extension=*,compress_mode=fs,compress_log_size=2" TREE` (f2fs-tools 1.16, Ubuntu 6.8 kernel
in QEMU/TCG) so the kernel compressed every file with its own `lzo-rle`. `f2fs_lzorle_expect.json` is the manifest of the source
tree. The decoder test patches `f2fs.decompress_cluster` in process (handlers run un-isolated).

## EROFS plain chunk format (no chunk index)

`erofs_chunk_plain.img.xz`: `mkfs.erofs --chunksize=4096 IMG TREE` (erofs-utils 1.7.1) on the `smalltree.sh` tree (`mkerofs.sh`); the
file's chunks are a table of 4-byte block addresses (no `CHUNK_INDEXES` flag). `erofs_chunk_plain_expect.json` is the manifest of the
source tree. `erofs.py` (not this lane's scope) reports such files as "chunk-based file without an index table"; the test is
`xfail` until the patch in `docs/lanes/fs10.md` is applied there.

## ext3 volume with a damaged size field (hang regression)

`ext3_hugesize.img.xz`: `unc3s` after an in-process mutation run (seed 7, case 15 of `mut2.py`) that set the size of one file to
118,747,255,799,823 bytes; it made the reader zero-fill a 16 GiB sparse file for minutes. The reader now refuses a size over
`max(1 GiB, 256 x volume size)`.
