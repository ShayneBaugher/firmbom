# Lane fs4: file systems and disk images, round 4 (branch u4/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Reference images are written by the real Linux kernel
drivers inside a throwaway qemu VM (see `tests/fixtures/fs4/README.md`); big images and tools live in
`D:\firmbom-work\u4\dl\fs\`.

## Census (state at the start of the round)

| format | state at start | this round |
|---|---|---|
| NILFS2 | named with superblock facts (`fs_named.py`) | **opened** (`fs4_nilfs2.py`) |
| JFS | named with facts | **opened** (`fs4_jfs.py`) |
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

## JFS (`handlers/fs4_jfs.py`): opened

Layout from the jfsutils / kernel `jfs_superblock.h`, `jfs_dinode.h`, `jfs_imap.h`, `jfs_xtree.h`, `jfs_dtree.h` field
lists, checked against kernel-written images (several details were taken from the images: the aggregate inode table
sits at byte 0xB000, an IAG covers 4096 inode numbers, short symlinks live at inode offset 256). Superblock, aggregate
inode table (primary, else the secondary copy named by the superblock), the fileset inode-allocation-map file, IAG pages
and inode extents, xtrees (leaf and internal pages, unrecorded extents as zeros, holes) and dtrees (inline root,
internal and leaf pages, UTF-16 names chained over slots). The volume length is taken as aggregate size plus the inline
log and fsck areas (the log lies after the aggregate, inside the image).

Verified on images the Linux 6.8 `jfs` driver wrote after `mkfs.jfs` 1.1.15: a 16 MiB image (82 entries) and a 128 MiB
image (3 023 entries incl. a 20 MiB file and a 3000-entry directory), both after a delete-and-recopy: every file hash,
link target and entry kind equals the source manifest (0 differences).

Not read: the journal (a volume not cleanly unmounted is read as it lies on disk and a warning says so), extended
attributes and ACLs, compressed extents (never written by Linux; read as stored with a warning), the dtree "directory
table" index. Names are UTF-16 as stored: a volume written by a driver mounted with the default Latin-1 `iocharset`
holds the UTF-8 bytes as separate characters and reads back that way.
