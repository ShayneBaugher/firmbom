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
