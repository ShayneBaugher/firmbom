# Lane fs3: file systems and disk images, round 3 (branch u3/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Reference tools and large images live outside the
repository in `D:\firmbom-work\u3\dl\fs\` (`sq1/` squashfs 1.3r3 sources and images, `sh/` build scripts).

## Census (what the engine does with each format named in the plan, at the start of the round)

| format | state at start | this round |
|---|---|---|
| squashfs 1.0 | named, `Unreadable` (needed `unsquashfs`) | **opened** (`squashfs_v1.py`) |
| yaffs1 | `data` | **opened** (`fs3_yaffs1.py`) |
| ext2/3/4 damaged primary superblock / group descriptors | not opened | **opened** from a backup superblock (`fs3_ext.py`, wired in `fs_a.Ext`) |
| ext3/4 journal with committed, un-checkpointed transactions | read as on disk (stale) | **replayed** into a read overlay (`fs3_ext.py`) |
| FAT12/16/32 damaged first FAT copy, damaged FAT32 boot sector | read the first copy / failed | **opened** (`fs3_fat.py`, wired in `fs_b.py`) |
| EWF E01 sets whose segments are members of another container | segments listed only | **opened** by `fs3_ewf_set.join_entries` (engine call still needed) |
| QCOW2 zstd clusters, extended L2 | named unsupported | **opened** (`fs3_qcow2x.py`) |
| QCOW2 external data file; VMDK descriptor + extent files (flat, split, twoGbMaxExtent) | `data` / unsupported | **no reader**: the extents are other files, which a single-file scan does not see |
| VHD dynamic, VHD fixed, VDI (dynamic, static), VHDX (dynamic, fixed), VMDK monolithic and streamOptimized, QCOW2 zlib and v2 | opened | checked again on qemu-img output: raw image equal to the source (VHD dynamic differs only by its CHS-rounded size) |
| btrfs send streams | `data` | **opened** (`fs3_btrfs_send.py`) |
| NILFS2, JFS | named with facts (`fs_named.py`) | **named-closed**: no reader written (see below) |
| bcachefs, ZFS | named with superblock / label facts (`fs_named.py`) | **named-closed**, nothing to add: the facts are already reported, no public layout short of the full b-tree / DMU code opens them |
| WIM LZMS (ESD) | named, not read | **named-closed**: needs an LZMS decoder (adaptive range coder, LZ and delta matches), not written |
| UDF 2.50 / 2.60 | read (metadata partition, `udf.py`) | no reference image: `mkudffs` writes 2.50 / 2.60 only for dvdrw / bdr media, which the Linux driver cannot mount for writing, so no populated image could be made; 2.01 verified |
| SPIFFS, LittleFS, UBI raw NAND with OOB | opened (`mcu_spiffs.py`, `littlefs.py`, `mcu_littlefs1.py`, `nand_oob.py`) | nothing to add; no new reference images |
| LUKS 1 / 2 | named with header facts (`fs_named.py`) | **named-closed**, already complete |
| BitLocker | `data` | **named-closed** (`fs3_volumes.py`), layout-checked on a synthetic volume only |
| LVM2 physical volume, Linux md v1.1/v1.2 member | `data` | **named-closed** with VG / LV names and array facts (`fs3_volumes.py`), from real lvm2 and mdadm images |
| FileVault 2 / CoreStorage | `data` | **no public layout checked**: no tool and no sample to verify a header against; not implemented |

## squashfs 1.0 (`handlers/squashfs_v1.py`): opened

Layout from the squashfs 1.3r3 release (`squashfs_fs.h`, the kernel patch). Both byte orders, `-noI` / `-noD`,
`-check_data` (marker byte after each metadata block header), block sizes 4096 and 32768; directories of more than 256
entries; symlinks; device, FIFO and socket inodes (reported as non-file entries); the uid group in the inode type
(types 6..15) and the "gid = uid" index are parsed past but ownership is not recorded. 1.0 has no fragments, no
holes: the last block of a file is short. Wired into `SquashfsLegacy.extract` (`fs_a.py`): a version 1 image goes to
this reader first; when it fails before adding any entry the old external-tool path (and its `Unreadable` report)
still applies.

Verified: images written by the real squashfs 1.3r3 `mksquashfs` (built 32-bit, because the 1.x structures hold a
`time_t`; it segfaults as a 64-bit build) for four variants of a 345-entry tree: every file hash, link target and kind
equals the source tree's own manifest (0 differences). A 484-entry tree with files up to 200 KB and a 4 KiB block size
was checked the same way (le, be, noI+noD, check_data, -b 4096). Two 1.0 images written by another party (the unblob
test set, LE and BE) give the same three file hashes as their reference output.

Not read: uid/gid values, mkfs time; vendor-magic (`shsq`, `qshs`, ...) 1.0 images are accepted by the reader but
**not verified on a real sample**.

## yaffs1 (`handlers/fs3_yaffs1.py`): opened

512-byte chunks with a 16-byte spare area (`yaffs_Spare`, packed tags 1), both byte orders, headers and data chunks
with serial-number supersede, deleted chunks (page status 0) and bad blocks skipped, files, directories, symlinks, hard
links, special objects (named only). Probe: root header at offset 0 with matching tags (chunk 0, object 1, serial 0,
byte count 0x3ff) and at least one more valid chunk among the first 32. A header size claim beyond the data chunks
present (by more than 1 MiB) is clipped with a warning rather than zero-filled.

Verified: a real `mkyaffsimage` image (Android mirror of the yaffs2 sources, 53 objects, multi-chunk files, hard link,
symlink): every hash and link target equals the source tree. Big-endian and link cases on three images written by other
tools (unblob test set). Not verified on a real sample: serial-number supersede and deleted-chunk handling after
in-place updates (no sample has them); 1024-byte-chunk yaffs1 builds (closed, not detected).

## Environment note

Installing `gcc-multilib` in `binsbom` (needed only to build the 32-bit squashfs 1.x writer) removed the cross
compilers (aarch64, arm-gnueabihf, mips, mipsel, powerpc, riscv64 gcc/g++). They were reinstalled afterwards from the
archive; nothing else changed. A 32-bit build is still present as a binary under `D:\firmbom-work\u3\dl\fs\sq1`.

## Fuzzing

`fixtures`-based in-process mutation run (1-6 byte changes, 20% truncation, seeds: both real squashfs 1.0 images, three
yaffs1 images), 240 s, seed 1, through the full engine: 234 runs, 0 exceptions, slowest scan 4.6 s (process start on a
loaded machine). `python -m bench fuzz yaffs1` was started but its corpus seed index rebuild did not finish within this
session, so it is not reported.

## ext2/3/4 salvage and journal replay (`handlers/fs3_ext.py`)

Backup superblocks are tried at group 1, 3, 5, 7, 9 (`first_data_block + g * blocks_per_group`; `s_block_group_nr`
must equal the group) when the primary superblock's fields or its group descriptors fail the plausibility checks; the
backup (with its group descriptors) is overlaid on the damaged image through `Overlay`, nothing is written. Jbd2
replay (descriptor, commit and revoke blocks, 64-bit tags, checksum v2/v3 tag sizes, wrap-around, revoke by sequence)
puts committed blocks into the same overlay (at most 64 MiB). Verified on real mke2fs images with the superblock
trashed, the group descriptor table zeroed (ext4 and ext2), and a journal with two committed, un-checkpointed
transactions written with `debugfs -w` (jo/jw/jc): the files equal the manifest taken after `e2fsck -fy`. A zeroed
primary superblock (magic gone) is not detected: the engine finds ext through the magic, and carving is out of scope.

## FAT damage (`handlers/fs3_fat.py`)

The FAT copy used is the first that passes a sanity check (media byte in entry 0, end-of-chain entry 1, every cluster
link inside the volume); otherwise the first copy with a warning. A FAT32 boot sector with trashed BPB fields but the
`FAT32` string at offset 82 is replaced by the backup boot sector (sector number from offset 50, else 6). Verified on
mkfs.fat / mcopy images (FAT12, FAT16, FAT32 with two FATs) damaged by zeroing the first FAT and by overwriting boot
sector bytes 11-35: the tree equals the source in all four.

## EWF sets in a container (`handlers/fs3_ewf_set.py`)

`join_entries` has the signature of `arc_split.join_entries`: segments `X.E01`, `X.E02` ... among a container's members
are staged under their names in a scratch directory and rebuilt by the EWF reader into `X.raw`, with `joined_from`.
A missing middle segment is named and nothing is joined; a partial set gives a partial image with the reader's warning.
**The engine does not call it yet**: `Engine._sibling_entries` (engine.py, not in this lane) has to add
`("ewf set", fs3_ewf_set.join_entries)` to its tuple. Verified on three real ewfacquire segments (hash of the rebuilt
image equals the source).

## QCOW2 (`handlers/fs3_qcow2x.py`)

Priority one above `vmdisk.Qcow2`; matches only version 3 images with zstd compression, extended L2 or both, and
leaves the rest to the old reader. Verified on qemu-img 8.2 output (zstd, extended_l2, both): raw image hash equals
the source. Note for the coordinator: `tests/test_vmdisk.py::test_qcow2_unsupported_feature_is_not_expanded` uses
incompat bit 0x10 (extended L2) as its "unsupported feature"; that feature is now read, so the test should use 0x4
(external data file). That file is outside this lane and was left as it is, so the test fails on this branch.

## btrfs send (`handlers/fs3_btrfs_send.py`)

Stream versions 1 and 2 (encoded writes of v2 are refused with a warning), commands replayed into a tree; full
streams are checked against a real `btrfs send` of a subvolume with a hard link, symlink, fifo, 5 MB sparse file and
a renamed directory entry (0 differences); an incremental stream lists what it holds and names its parent snapshot.
CRC32C is not checked, clone sources are not available (read as zeros, flagged).

## Volume members (`handlers/fs3_volumes.py`)

LVM2 labels (checksum verified; volume group, logical volume names, PV size, data start from the text metadata), md
version 1.1/1.2 superblocks (checksum verified; level, devices, array name and UUID, member number, data offset), and
BitLocker volumes (`-FVE-FS-`, sector size, volume size, GUID, metadata offsets and version). Named, not opened.
md 0.90 and 1.0 (superblock at the end of the member) are not detected.

## Not done in this round

- NILFS2 and JFS readers: both are named with facts by `fs_named.py`; a reader needs the DAT / checkpoint / segment
  chain (NILFS2) or the inode map, xtree and dtree structures (JFS). I did not write them: neither could be checked
  against anything but the mkfs tools' own images, and the layouts are not documented in one place.
- WIM LZMS, FileVault 2 (see the census), VMDK descriptor sets, QCOW2 external data files.
- `bench fuzz` could not seed `qcow2x` (seeds: 0); the in-process mutation run below covers it instead.

## Fuzzing, round two

In-process mutation (1-7 byte changes, 20% truncation, seeds: btrfs send full/incremental, qcow2 zstd + extended L2,
LVM2 PV, md member, damaged FAT12), 200 s, seed 1, through the full engine: see the result line appended below.

Result: 278 runs, 0 exceptions, slowest scan 9.1 s (process start under load).
