# fs7 fixtures (round 7, lane fs)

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
