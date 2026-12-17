# Lane fs4: file systems and disk images, round 4 (branch u4/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Reference images are written by the real Linux kernel
drivers inside a throwaway qemu VM (see `tests/fixtures/fs4/README.md`); big images and tools live in
`D:\firmbom-work\u4\dl\fs\`.

## Census (state at the start of the round)

| format | state at start | this round |
|---|---|---|
| NILFS2 | named with superblock facts (`fs_named.py`) | **opened** (`fs4_nilfs2.py`) |
| JFS | named with facts | **opened** (`fs4_jfs.py`) |
| WIM LZMS (ESD) | named, not read | **opened** (see "WIM LZMS and solid resources") |
| UDF 2.50 / 2.60 | read (`udf.py`), only 2.01 verified | **VAT opened; metadata partition and VAT verified** (see "UDF 2.50") |
| bcachefs, ZFS | named with facts | **named-closed, unchanged** (see "bcachefs and ZFS") |
| WIM LZMS (ESD, solid, `--compress=LZMS`) | named, not read ("LZMS is not read") | **opened** (`fs4_lzms.py`, `wim.py`) |
| UDF 2.50/2.60 (metadata partition, VAT) | metadata partition read; VAT reported only | **opened** (`udf.py`: VAT read added), verified against the kernel driver |
| ReFS | `data` | **named-closed** (`fs4_refs.py`), not verified on a real sample |
| ext4 fscrypt (encrypted directories) | read as ciphertext (binary names, noise files) | **named-closed** (`fs_a.py`, `_ExtWalker.add`) |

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

## ext4 fscrypt: named-closed (`handlers/fs_a.py`)

An inode with `EXT4_ENCRYPT_FL` (0x800) holds ciphertext: its name (in the parent directory), its contents and, for a
symlink, its target. The reader used to walk into such a directory and emit binary names and noise files. It now stops
at the directory: the directory entry is kept, one `encrypted-directory-contents` entry (kind `other`) stands for what is
below, a warning gives the number of entries, and `meta.ext.encrypted_entries` counts the encrypted roots. A stray flagged
file or symlink outside an encrypted directory becomes an `encrypted` entry. Reason: the master key is not in the image.
Verified on a kernel-written image (v2 policy AES-256-XTS/CTS, key added through `FS_IOC_ADD_ENCRYPTION_KEY`); F2FS
already named its encrypted inodes (`f2fs.py`), unchanged.

## ReFS: named-closed (`handlers/fs4_refs.py`)

Boot sector only (libyal libfsrefs documentation): `ReFS` signature at 3, `FSRS` at 16, sector count, bytes per sector,
sectors per cluster, version, serial. Named as `refs-volume` with a warning; the B+-tree layout below the boot sector
is unpublished. Strict probe (signature pair, power-of-two cluster, 512/4096-byte sectors, version 1-4); random and zero
data do not match. **Not verified on a real sample**: no ReFS image was available (no tool writes ReFS outside Windows),
so the offsets rest on the documentation and the test builds its boot sector from them.

## UDF 2.50 / 2.60: VAT opened, metadata partition verified (`handlers/udf.py`)

Added: virtual partitions. The table is the file entry (type 248) in the last recorded block, found by scanning back up to
64 blocks from the end and checking the descriptor CRC and that its tag location equals the block number inside the
partition; the table is the 1.50 form (36-byte `*UDF Virtual Alloc Tbl` trailer) or the 2.00+ form (header whose first
two bytes give its length), inline or in extents. A virtual block resolves to the physical block the entry names; an
unallocated entry (0xFFFFFFFF) or a block outside the table is reported as damage for that file, not guessed. Only the
latest table is used, so superseded files disappear as the kernel shows them.

Verification: no tool writes a populated VAT or metadata-partition volume on a file (mkudffs 2.50 handles only
write-once media; the kernel cannot write them), so `mkudf.py` writes both from ECMA-167/OSTA UDF, and the Linux udf driver
is the independent reader: both volumes mounted read-only in the VM and produced a tree equal to the source (82/82).
firmbom produces the same 82 entries with equal hashes. UDF 2.60 differs by the 2.50 layout only in the identifier suffix
and the optional metadata bitmap (free space only, not needed to read). Not verified: sparable partitions with
remapped packets (read without remapping, as before), multi-session VAT chains (only the last table is read),
real-disc samples.

## WIM LZMS and solid resources: opened (`handlers/fs4_lzms.py`, `handlers/wim.py`)

`fs4_lzms.decompress(block, out_len)` is a from-the-description LZMS decoder (the format is documented only by the wimlib
sources, read for constants and layout; nothing copied): forward range decoder with 64-bit probability histories, backward
Huffman/raw-bit stream, five adaptive canonical codes (ties to leaves), LZ and delta matches with delayed repeat queues, and
the x86 filter undone over the block. The offset and length slot tables are derived from their extra-bit counts instead of
being copied. `wim.py` now also reads solid resources (header 16 bytes, 32-bit chunk-size table, resource and stream entries
in one lookup-table run) and skips and reads the per-file stream entries that follow a dentry (the unnamed stream's hash;
named streams are counted in a warning, not extracted; this also fixed trees containing reparse-point symlinks, which
stopped the walk at the first one).

Verified against wimlib 1.14.4: 87-entry trees equal wimlib's extraction for the plain-LZMS and solid images; a 15 MB set of
real x86-64 binaries decodes to the lookup table's SHA-1 for every stream (chunk 32 KiB, 64 MiB). Guards: exhausted input
(forward or backward) beyond a few units raises instead of decoding zeros to the end of a 64 MiB chunk; solid chunk size must be a
power of two up to 256 MiB; solid uncompressed size up to 1 TiB must lie inside the file. Hostile tests: damaged headers and
byte-flipped blocks fail fast.

Not done: speed (pure Python: roughly 0.5 MB/s, so a multi-gigabyte ESD takes hours and the engine's limits apply first),
WIMBoot / pointer-only WIMs, encrypted or pipable WIMs, named data streams, hard-link groups beyond what the lookup hash gives.

## bcachefs and ZFS: named-closed, not opened (`handlers/fs_named.py`, unchanged)

Both stay named with the facts their superblocks give (bcachefs version and device count; ZFS pool facts from a real pool
image). They were not opened in this round, deliberately, after the first four formats and the UDF/WIM work:

* bcachefs: reading even an uncompressed, unencrypted single-device volume means walking the btree (bkey format with
  per-node packed key formats, extents with checksums and replicas, the inode, dirent and xattr btrees, journal replay for
  data not yet written into the trees). The on-disk format is still moving between kernel releases (the Linux 6.8 module in
  the reference VM and the installed bcachefs-tools disagree about minor versions), so a reader written now would be checked
  against a moving reference. `bcachefs-tools` and `bcachefs.ko` are available in the lane environment for a later round.
* ZFS: a single-vdev, unencrypted reader needs the uberblock ring, the block-pointer tree with DVA indirection, the DMU
  object sets, the ZAP (micro and fat) directory format, dnode block layouts and LZ4/LZJB/gzip/zstd record decompression.
  The OpenZFS module is in the reference kernel packages, but no pool-building tool was installed in this round.

Neither is guessed at: they end named with a reason. `apfs.py` was not changed: it reads the current tree and says so for
volumes with snapshots; no tool in the lane environment writes APFS, so snapshot handling is not verified.
