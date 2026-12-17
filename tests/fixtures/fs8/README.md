# Fixtures of lane fs8

* `zfs8_zr3_dev1..5.img.xz`: a RAID-Z3 pool of five 64 MiB file devices ("tank"), written by the Ubuntu 6.8 kernel's
  OpenZFS 2.2 module in QEMU/TCG with `tests/fixtures/fs7/mkzfs7.sh OUTDIR 5 raidz3` (the same source tree as the fs7
  pools; its expected hashes are `tests/fixtures/fs7/zfs7_tree.json`, taken from the source tree, not from firmbom).
  Each device image was compressed with `xz -9e` (Python `lzma`, preset 9|EXTREME).
  The RAID-Z2 pool (4 devices) used with it is `tests/fixtures/fs7/zfs7_zr2_dev*.img.xz`.

## bcachefs volumes that were not shut down cleanly

`bcachefs_unclean_{a,b}.img.xz`: 128 MiB images written by the Ubuntu 6.8.0-155 kernel's `bcachefs` module in QEMU/TCG with
`mkbcachefs8.sh OUTDIR TREEDIR bcachefs_mods.sh "<format options>"` (bcachefs-tools 1.3.4 `bcachefs format`). The guest
populates the volume from the 115-entry source tree used for the fs7 images, runs `sync`, then runs `bcachefs_mods.sh`
(overwrites, a removal, a rename, new files, a 1,200-file burst that splits an inode B-tree node, and a final `dd conv=fsync`
that flushes the journal but not the B-tree nodes), and powers off with `poweroff -f` without unmounting. The kernel
logged a failed B-tree node write on image `a` while it lost power (a genuinely torn state).
`bcachefs_unclean_tree.json` is the same source tree with `bcachefs_mods.sh` run on the host (SHA-256 of files, link targets),
so it is taken from the source, never from firmbom. Both images have the same tree.

| image | format options |
|---|---|
| a | `--block_size=4096` |
| b | `--block_size=512 --compression=lz4 --data_checksum=crc64 --metadata_checksum=crc64` |

## LVM2 thin pool across two physical-volume files

`lvmthinset_pv{1,2}.img.xz`: two 8 MiB physical-volume files written by `mklvmthinset.sh OUTDIR` (lvm2 2.03.16, kernel
device-mapper in WSL, loop devices, `vgcreate -s 256k`): group `vgs`, a 10 MiB thin pool whose data volume runs from the end
of one file into the other, a 9 MiB thin volume `thin1` (ext2) holding a 7.5 MB file, and a thin snapshot `thinsnap` taken
before the file was removed. `lvmthinset_expect.json` holds the file hashes taken through the kernel's mount of each volume.
