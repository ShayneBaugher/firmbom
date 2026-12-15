# fs2 fixtures (file systems and disk images, lane `fs`)

`build/` holds the scripts that made them (tree generators, manifest writer, mkfs wrappers, the QEMU populate script).

All trees are invented ("Acme Roadrunner"); `*.manifest` files list `kind<TAB>path<TAB>size<TAB>sha256 | link target`
for the source tree each image was built from (taken from the populated tree, not from firmbom output).

`*.spk.xz` are xz-compressed sparse packs written by `build/sparsepack.py`: `b"SPK1"`, u64 total size, u32 granularity, then `(u64 offset, u32 length, data)` runs
of non-zero data. `tests/test_fs_sparse.py` loads them into an in-memory image. mkfs.xfs 6.6 refuses file systems
under 300 MB, so the images are 310 MB logically and a few hundred KB packed.

| Fixture | Built with |
|---|---|
| `xfs-fx5` | xfsprogs 6.6.0 (Debian, WSL, kernel 6.18): `mkfs.xfs -f -m crc=1 -i size=512 -n size=4096`, loop-mounted, populated by a Python script (regular files, sparse file, 30-extent file, short-form / block / leaf directories, short / 200-byte / 840-byte symlinks, FIFO, char device, hard link), unmounted. |
| `xfs-fx4` | `mkfs.xfs -f -m crc=0 -b size=1024 -i size=256 -n size=4096 -p <protofile>` (the kernel cannot mount v4 file systems; the protofile lists the same tree, so the hard link is a copy). |
| `minix-v1-n14`, `minix-v2-n30`, `minix-v3-n60` | `mkfs.minix -1 -n 14` / `-2 -n 30` / `-3` (util-linux 2.39) on 4 MiB files, then populated by the Ubuntu 6.8 kernel's minix driver in a QEMU guest (`build/vmpop.sh`, `build/runminix.sh`) with `build/mktree_old.py` (names under 15 characters, 700 KB file through the double-indirect zones, sparse file, 100-entry directory, symlinks, FIFO, device, hard link). Whole images, xz. |
| `reiserfs-3.6` | `mkreiserfs -f -f -q --format 3.6 -l ACMEVOL` (reiserfsprogs 3.6.27) on 48 MiB, populated the same way (`build/runreiser.sh`, `mktree.py` with `SMALL=1`). The image also holds `.reiserfs_priv`, which the driver creates at mount. |
| `reiserfs-3.5-empty` | `mkreiserfs --format 3.5` on 40 MiB, not populated (the 6.8 kernel rejected the volume). |
| `luks1.head.xz`, `luks2.head.xz` | first 64 KiB of `cryptsetup luksFormat --type luks1` / `luks2` (cryptsetup 2.7, test passphrase, `--pbkdf pbkdf2 --pbkdf-force-iterations 1000`) on files; the key material is not usable without the passphrase and holds no data. |
| `bcachefs.head.xz`, `jfs.head.xz`, `nilfs2.head.xz` | first 64 KiB of `mkfs.bcachefs` / `mkfs.jfs` / `mkfs.nilfs2 -L ACMEVOL` images. |
| `zfs-unclean_export.dat.bz2` | OpenZFS test data `tests/zfs-tests/tests/functional/cli_root/zpool_import/blockfiles/unclean_export.dat.bz2` (https://github.com/openzfs/zfs), a real 64 MiB pool image (CDDL project data, 14 KB compressed). |
| `partclone-ext.pcl.xz` | `partclone.extfs -c -s disk.raw -o disk-ext.pcl` (partclone 0.3.27) of the 12 MiB ext4 above; `partclone-ext.raw.sha256` is the source's sha256, `disk-tree.manifest` its tree. |
| `partclone-fat.pcl.xz` | `partclone.fat32 -c` of an empty 16 MiB FAT32 (`mkfs.vfat -F 32`). |
| `qed-64k.img.xz`, `qed-4k.img.xz` | `qemu-img convert -f raw -O qed disk.raw` and `-o cluster_size=4096,table_size=4` (QEMU 8.2) of the 12 MiB ext4; `disk.raw.sha256` is the source's hash. |
| `parallels.img.xz` | `qemu-img convert -f raw -O parallels disk.raw` (QEMU 8.2). |
| `ewf-e01.E01` | `ewfacquire -t ewf-e01 -f encase6 -c deflate:best -b 64 -S 4M` (libewf 20230212) of the 12 MiB ext4. |
| `ewf-smart.s01.xz`, `.s02.xz` | `ewfacquire -f smart -c none -S 5M` segments 1 and 2 of 3 (segment 3 not kept). |
| `chd-{none,zlib,lzma,huff,multi,default}.chd.xz` | `chdman createhd -i disk.raw -o x.chd -c <codec>` (MAME 0.264; multi is `-c lzma,zlib,huff`; default has flac and is only named), 4 KiB hunks, of the 12 MiB ext4. |
| `iso-a0.cso.xz`, `iso-a2.cso.xz`, `iso.zso.xz` | `build/mkcso.py` (own writer) of the 12 MiB ext4 with 2048-byte blocks, align 0 / 2; no third-party tool. |
| `vma-2dev.vma.xz` | `build/mkvma.py` (own writer from pve-qemu vma.h): the 12 MiB ext4 as `drive-scsi0`, a 71404-byte `drive-efidisk0`, two config blobs. |
