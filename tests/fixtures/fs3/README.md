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

## yaffs1 (`tests/test_fs3_yaffs1.py`)

`y1_mk.img` (78 KB, little endian): `mkyaffsimage tree out` built from the Android mirror of the yaffs2 tree
(https://android.googlesource.com/platform/external/yaffs2, `yaffs2/utils/mkyaffsimage.c` + `yaffs_ecc.c`,
`gcc -w -O2 -I.. -DCONFIG_YAFFS_UTIL`), 53 objects: files of 0, 513, 1024, 20000 bytes (multi-chunk), a hard link, a
symlink, an empty directory. `y1_manifest.txt` is made from the source tree (`path kind sha256-or-target`), not from
firmbom. Script: `D:\firmbom-work\u3\dl\fs\sh\mky1.sh` (not committed).

`y1_fruits_le.yffs`, `y1_fruits_be.yffs`, `y1_links.yaffs`: copied unchanged from the MIT-licensed onekey-sec/unblob test
set (`tests/integration/filesystem/yaffs/__input__`); written by other tools, the big-endian one on a big-endian host
(mkyaffsimage only writes host byte order). Expected contents are that repository's `__output__` files.

## ext2/3/4 damage (`tests/test_fs3_ext.py`)

All four are 16 MiB, 1 KiB-block images written by e2fsprogs 1.47 (`mke2fs -q -t ext4|ext2 -b 1024 -d tree img 16M`,
`tree` = invented files, one symlink, 30 small files), xz-packed (about 26 KB each). Script:
`D:\firmbom-work\u3\dl\fs\sh\mkext.sh`.

| file | damage |
|---|---|
| `ext_salv_sb.img.xz` | ext4, primary superblock bytes 0-0x37 and 0x3a-0xff overwritten, magic kept |
| `ext_salv_gdt.img.xz` | ext4, primary group descriptor block zeroed |
| `ext_salv_ext2.img.xz` | ext2, primary group descriptor block zeroed |
| `ext_jrn.img.xz` | ext4 with two committed journal transactions that overwrite the first block of `data/a.txt` and `data/c.txt` (`debugfs -w`: `jo`, `jw -b N file`, `jc`), not checkpointed |

`ext_base_manifest.txt`: `path kind sha256-or-target` of the source tree. `ext_jrn_manifest.txt`: the same listing taken
from `ext_jrn.img` after `e2fsck -fy` replayed its journal (the independent oracle for the replay).

## FAT damage (`tests/test_fs3_fat.py`)

Images made with dosfstools `mkfs.fat -F 12|16|32 -f 2` (FAT32 also `-R 32`) and populated with mtools `mcopy -s`
(`hello.txt`, `docs/readme.long-name.txt` with a long file name, `docs/deep/leaf.bin` 30000 bytes, `bin/tool.exe`); then
damaged, then xz-packed. `fat_manifest.txt` is the source tree (`path kind sha256`). Script:
`D:\firmbom-work\u3\dl\fs\sh\mkfat.sh`.

| file | damage |
|---|---|
| `fat_d_f12_fat1.img.xz` (1.44 MB), `fat_d_f16_fat1.img.xz` (20 MB), `fat_d_f32_fat1.img.xz` (40 MB) | first FAT copy zeroed |
| `fat_d32_boot.img.xz` | FAT32, boot sector bytes 11-35 overwritten (the `FAT32` string at 82 and the backup at sector 6 kept) |

## EWF segment sets inside a container (`tests/test_fs3_ewf_set.py`)

`ewf_set.E01.xz`, `.E02.xz`, `.E03.xz`: libewf `ewfacquire` (Ubuntu 24.04) of a 2.6 MB raw image (mostly zeros plus text),
`-c none -f encase6 -S 1M -b 64 -d sha256`, xz-packed; `ewf_set.raw.sha256` is the raw image's SHA-256. Script:
`D:\firmbom-work\u3\dl\fs\sh\mkewf.sh`.

## QCOW2 zstd and extended L2 (`tests/test_fs3_qcow2x.py`)

A 3 MB ext2 (`mke2fs -d`, hostname file, 150 KB random library, text) converted by qemu-img 8.2: `sm_zstd.qcow2.xz`
(`-c -o compression_type=zstd`), `sm_ext_l2.qcow2.xz` (`-o extended_l2=on,cluster_size=16384`), `sm_ext_zstd.qcow2.xz`
(both, compressed). `sm_raw.sha256` is the raw image's SHA-256. Script: `D:\firmbom-work\u3\dl\fs\sh\mkq2.sh`.

## Volume members (`tests/test_fs3_volumes.py`)

`vol_pv.img.xz`: 24 MB LVM2 physical volume, group `vgacme`, logical volumes `root` and `data` (lvm2 2.03.16 on a loop
device). `vol_m1.img.xz`, `vol_m2.img.xz`: the two members of a 8 MB md RAID1, metadata 1.2, name `acme-md`
(mdadm 4.3). Both made inside `unshare -u` with the host name set to `acmehost`. Script:
`D:\firmbom-work\u3\dl\fs\sh\mkvol.sh`. The BitLocker volume the test uses is built in the test from the libbde layout
(synthetic: no BitLocker tool exists on the build host).

## btrfs send streams (`tests/test_fs3_btrfs_send.py`)

`bsend_full.send.xz`: `btrfs send` (btrfs-progs 6.6.3, stream v1) of a read-only snapshot `s1` of a subvolume on a loop-mounted
btrfs (hostname file with a hard link and an xattr-free mode 600, a symlink, a fifo, a 200 KB random library, a 5 MB sparse
file, a 390 KB text file, an empty directory). `bsend_incr.send.xz`: `btrfs send -p s1` of snapshot `s2` (adds
`etc/added.txt`, removes the fifo, renames the text file). `bsend_manifest.txt`: the tree of `s1` (`path kind sha256 | target`).
Scripts: `D:\firmbom-work\u3\dl\fs\sh\mkbsend1.sh`, `mkbsend2.sh`.
