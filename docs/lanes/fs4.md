# Lane fs4: file systems and disk images, round 4 (branch u4/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Reference images are written by the real Linux kernel
drivers inside a throwaway qemu VM (see `tests/fixtures/fs4/README.md`); big images and tools live in
`D:\firmbom-work\u4\dl\fs\`.

## Census (state at the start of the round)

| format | state at start | this round |
|---|---|---|
| NILFS2 | named with superblock facts (`fs_named.py`) | **opened** (`fs4_nilfs2.py`) |
| JFS | named with facts | see below |
| WIM LZMS (ESD) | named, not read | see below |
| UDF 2.50 / 2.60 | read (`udf.py`), only 2.01 verified | see below |
| bcachefs, ZFS | named with facts | see below |

## NILFS2 (`handlers/fs4_nilfs2.py`): opened

Layout from the kernel's `nilfs2_ondisk.h` field list and `Documentation/filesystems/nilfs2.rst`. The superblock
(checksum verified; the second copy in the last block is used when the first is stale or damaged) leads to the
newest partial segment; the segment summary chain (CRC-checked, sequence numbers followed across segments, like the
kernel's roll-forward) finds the newest intact super root (CRC-checked), whose DAT and checkpoint-file inodes give the
newest valid checkpoint and with it the inode file. Block maps (direct tables and B-trees of any depth, virtual block
numbers through the DAT, palloc group layout for DAT and inode file) are walked with node-reuse and count guards.
Regular files (holes read as zeros), directories, symlinks, FIFOs, sockets and devices (as non-file entries). Read:
the newest checkpoint only; older checkpoints and snapshots are counted in the report (`checkpoints`, `snapshots`).

Verified on images the Linux 6.8 `nilfs2` driver wrote after `mkfs.nilfs2` (nilfs-utils 2.2.9): 1 KiB blocks (96 MiB,
3 023 entries incl. a 20 MiB file and several DAT groups, after a delete-and-recopy so stale logs and four
checkpoints exist), 4 KiB blocks (64 MiB, 323 entries), and the 4 MiB fixture: every file hash, link target and
entry kind equals the source tree's manifest (0 differences).

Not read: older checkpoints / snapshots, extended attributes, ownership and timestamps beyond mtime, the data-block
checksum of a partial segment (a torn newest log is detected through the summary and super root checksums only).
When no intact super root can be found the volume stays named (`nilfs2-volume`, with the reason).
