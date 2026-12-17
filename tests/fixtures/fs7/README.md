# fs7 fixtures (round 7, lane fs)

## ZFS on several devices

`zfs7_<pool>_dev<N>.img.xz`: 64 MiB device images (xz), written by the Ubuntu 6.8.0-155 kernel's OpenZFS 2.2 module in
QEMU/TCG with `mkzfs7.sh OUTDIR NDEV TYPE [gang]` (`zpool create -o ashift=12 -O compression=lz4`, populated by `tar -x`,
exported). `zfs7_tree.json` is the listing of the source tree the script generates (SHA-256, link targets), taken from
the source. Pools: `zr1` = raidz1 of 3 devices, `zr2` = raidz2 of 4, `zs` = two top-level devices (stripe), `zm` = mirror
of 2 (only `dev1` is committed: either side holds the whole pool), `zg` = one device with `metaslab_force_ganging=8192`
and `metaslab_force_ganging_pct=100` so every block over 8 KiB is a gang block. A raidz3 pool of 5 devices was checked
the same way but is not committed (size).

## bcachefs

`bcachefs_{a,b,c,d}.img.xz`: 128 MiB images, xz-compressed (each under 50 KB). Written by the Ubuntu 6.8.0-155 kernel's
`bcachefs` module in QEMU/TCG with `mkbcachefs.sh` (formatted with bcachefs-tools 1.3.4 `bcachefs format`, populated
through the VFS from a source tree by `tar -x`, unmounted cleanly). The source tree is the one `bcachefs_tree.json`
lists (SHA-256 of files, link targets); it is the tree the round-6 ZFS fixtures were populated from and the list was
taken from the source, not from firmbom.

| image | format options | extras |
|---|---|---|
| a | `--block_size=4096` (crc32c-nonzero metadata and data) | in the guest: a subvolume, a snapshot of it that is then changed, `cp --reflink=always`, `setfattr` on a file and a directory |
| b | `--block_size=4096 --compression=lz4 --data_checksum=crc64 --metadata_checksum=crc64` | |
| c | `--block_size=4096 --compression=gzip --data_checksum=xxhash --metadata_checksum=xxhash` | |
| d | `--block_size=512 --compression=zstd --data_checksum=crc32c --metadata_checksum=none --btree_node_size=64k` | |

Command: `mkbcachefs.sh OUTDIR TREEDIR "<options, comma separated>" [snap]` (needs WSL with the QEMU kernel setup in
`/root/vmk`), then `xz -9e`.

## LVM2 thin pool and snapshots

`lvmthin.img.xz`: a 96 MiB physical-volume file written by `mklvmthin.sh OUTDIR` (lvm2 2.03.16, kernel device-mapper in
WSL, loop device): group `vgt` with a thin pool `tpool` (24 MiB), thin volumes `thin1` (ext4), `thin2` (ext2), a thin
snapshot `thinsnap` of `thin1` taken before further writes, and an ordinary volume `plain` (ext2) with a classic snapshot
`plainsnap`. `lvmthin_expect.json` was produced by the script mounting each volume read-only through the kernel and hashing
every file.
