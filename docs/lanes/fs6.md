# Lane fs6: file system remainder, round 6 (branch u6/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Fixtures: `tests/fixtures/fs6/README.md`.

## HFS+ extended attributes and resource forks (`handlers/hfsplus.py`): opened

* Attributes B-tree (TN1150): inline records (0x10) and fork records (0x20, with 0x30 continuation records keyed by the
  first block they map) become members `<path>#xattr/<name>` (directories and symlinks too; the volume root's are
  `#xattr/<name>`). `com.apple.decmpfs` stays internal. Names have `/` and NUL replaced by `_`. Extents of a fork attribute
  that do not cover its size are warned about.
* A non-empty resource fork becomes `<path>#rsrc`, except when decmpfs consumed it (types 4, 8, 10, 12).
* Finder info (catalog record) is not an attribute and is not emitted.
* Verified: volume written by the Ubuntu 6.8 `hfsplus` driver (inline `user.*` / `osx.*` attributes on files, directories,
  an empty value, a 3000-byte value): every member's SHA-256 equals the value passed to `setfattr` (the guest's
  `getfattr` listing agreed). The Linux driver writes no resource forks or fork attributes: those are covered by volumes
  built in code (fork attribute with a continuation record, resource forks over one and two blocks, damaged attribute
  tree) and, for resource forks, by the macOS-written `disks/hfsplus.raw.gz` (every `#rsrc` member's size equals the fork's
  logical size). **Fork-type attributes and resource-fork bytes are not verified against a macOS-written volume.**

## LVM2 volume groups across several PV files (`handlers/fs6_lvmset.py`): opened

* `join_entries` is a member hook in the model of `eng5_rarset`: among one directory's members it reads each large file's
  LVM2 label and metadata area (CRC-checked, via `fs3_volumes.Lvm2`), groups the physical volumes by volume group name
  and `id`, and writes every group with two or more files as one member `<vg>.lvmset` (envelope `FBLVMSET`, version,
  count, lengths, the files byte for byte). The files stay. A repeated physical volume id is not used (warning).
* `lvm2-vg-set` reads the envelope: newest checksum-verified metadata of any file; each file is matched to the group's
  `physical_volumes` by the id in its label; logical volumes become `<vg>/<lv>.img`. Segments may be linear or striped
  (several stripes interleaved by `stripe_size` chunks, stripe `i % n` holds chunk `i`). A volume with a segment on a
  physical volume whose file is absent is named (`other` + warning "not among the files of this set"); thin, snapshot,
  mirror, RAID, cache and VDO stay closed as in `fs5_lvm`.
* **Needs one line in `extract/engine.py` (outside this lane's scope)**: add `fs6_lvmset` to the import in
  `Extractor._sibling_entries` and `("lvm2 volume group", fs6_lvmset.join_entries)` to its tuple. Until then the
  handler is only reached by a member that is already an envelope; the tests patch the hook in for their duration.
* Verified on lvm2 2.03.16 (WSL, loop devices, device-mapper active) with three 8 MiB PVs: a linear 12 MiB volume over
  the end of PV 1 into PV 2 (an ext2 volume with a 7.4 MB file crossing the boundary), a 2-stripe 64 KiB volume on PV 1
  and PV 2, and a volume on PV 3. Each volume's SHA-256 equals `dd` of `/dev/vgset/<lv>`; with PV 3's file left out the
  first two still open and the third is named. The ext2 volumes open through the engine and their files have the
  written sizes.
* Not done: thin/snapshot/RAID/mirror/cache across files, `pvmove` in flight, metadata only on a PV that is absent.

## ZFS (`handlers/fs6_zfs.py`): opened (single vdev, or one side of a mirror), little-endian pools

Was: no match (carved as zlib streams). Now: labels (L0..L3, XDR configuration), highest-txg uberblock, MOS, object
directory `root_dataset`, DSL directories and datasets (children recursively, `$ORIGIN` and friends skipped), ZPL master
node, system-attribute registry and layouts (and spill blocks), directories as micro or fat ZAP, files through the dnode
block-pointer tree (indirect levels, holes as zeros, embedded block pointers). Members are listed under the data set name
(`tank/fs/...`), which coincides with the path below the pool's mount root. Every block read is checked against its
block pointer: fletcher4 and SHA-256 (a mismatch drops the object with a warning: a file's bad block becomes zeros and
the warning says so). Compression: off, lzjb, zle, lz4, gzip-1..9, zstd (magicless frames; needs the `zstandard`
module, otherwise named closed per block).
Named closed (reason in the warning): RAID-Z / dRAID, pools with several top-level devices (blocks on another device),
encrypted data sets, gang blocks, big-endian pools, checksum types other than off / fletcher4 / SHA-256, zvols
(`<name>#volume`), snapshots (not listed), xattr directories, ACLs. The intent log is ignored.

Verified on pools written by the Ubuntu 6.8.0-155 kernel's OpenZFS 2.2 module in QEMU/TCG (`mkzfs.sh`): ashift 12,
a source tree of 115 entries (400-byte-class files, a 460 KB compressible file crossing the direct-block limit, a sparse
1 MiB file, random data, 100 long names forcing a fat ZAP, symlinks including a 208-byte target held in a spill block,
a hard link, a FIFO), extracted into data sets with lz4, off, gzip-9, lzjb, zle, zstd, SHA-256 checksums and a nested
data set: every data set's entries equal the source tree entry for entry (SHA-256 of files, link targets, kinds). Not
verified: RAID-Z / mirror pools (a mirror's file should open; not tried), pools written on big-endian hosts, ashift 9,
`copies>1`, deduplicated pools, pools with a separate log or special vdev, old pool versions (znode bonus buffers are
implemented from the headers and never exercised), zstd above the default level.

## Not done in this pass

* **bcachefs**: the VM's 6.8 kernel does ship `bcachefs.ko`, so a reference image is now possible, but no reader was written (format still moving, large: superblock, journal, btrees for extents, inodes, dirents, xattrs). Stays named-closed (`unread_fs.py`).
* **APFS snapshots**: `apfs.py` unchanged; no tool in the lane environment writes APFS volumes with snapshots.
* **ext4 fscrypt names**: unchanged (ciphertext without the master key).
* HFS+ fork-type attributes and resource-fork bytes on a macOS-written volume (see above); ZFS RAID-Z, multi-vdev pools, encryption.
* The engine hook for `fs6_lvmset.join_entries` (one line in `engine.py`, see above).

## Fuzz

| handler | how | executions | findings |
|---|---|---|---|
| `lvm2-vg-set` | `python -m bench fuzz lvm2-vg-set --seconds 120 --seed 1` (seed `fixtures/fs6/lvmset_head.bin`) | 25 608 | 0 |
| `zfs` | `python -m bench fuzz zfs --seconds 120 --seed 1` (seed `fixtures/fs6/zfs_label.bin`: label only; the pool's data lies past the tool's 2 MiB seed limit) | 21 858 | 0 |
| `zfs` | own in-process mutation of the full pool images (random byte, 8-byte and 4-byte overwrites on non-empty 4 KiB pages; probe + extract, 20 s hang limit) pools a and b | 81 + 38 | 0 exceptions, 0 slow |
| `hfsplus` | `bench fuzz hfsplus` has no raw seed (the HFS+ fixtures are gzipped: 0 seeds, 317 908 executions on nothing); own in-process mutation of the code-built volume of `test_fs6_hfsplus.py` (header, catalog and attribute pages) | 2 173 | 0 exceptions, 0 slow |
