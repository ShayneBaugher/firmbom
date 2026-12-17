# Lane fs7: file system remainder, round 7 (branch u7/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Fixtures: `tests/fixtures/fs7/README.md`.

## bcachefs (`handlers/fs7_bcachefs.py`, `fs7_bcachefs_btree.py`, `fs7_bcachefs_vol.py`): opened

Was: named closed (`fs_named.py`, priority 38). Now: one device, cleanly unmounted, on-disk format 1.0..1.4 is read.

* Superblock at sector 8 (backup copies through the layout; the newest checksum-valid one wins). Checksums crc32c
  (both the zero-seed and the "nonzero" variants), crc64 (ECMA-182, MSB first) and xxhash64 are implemented; the first
  8 bytes of the 16-byte `bch_csum` are compared.
* B-tree roots come from the superblock's `clean` section. Nodes: magic, B-tree id, level and pointer sequence are
  checked; each bset is checked against its checksum; packed keys are unpacked with the node's key format, full keys
  as they are. Interior nodes are followed to the leaves.
* Tables are built for inodes, dirents, xattrs, extents, reflink, subvolumes, snapshots. Snapshot visibility: a key is
  visible in a subvolume when its snapshot id is the subvolume's snapshot or an ancestor; the nearest wins, whiteouts
  hide farther keys. A dirent of type subvolume opens that subvolume (also a snapshot of another) at its path.
* Files: extent keys are painted in (snapshot distance, write order), so a newer bset or a nearer snapshot overwrites
  older data. Extent kinds: pointer extents with/without a checksum entry (crc32/crc64/crc128), compression lz4, gzip
  (raw deflate), zstd (4-byte length prefix; needs `zstandard`, otherwise that extent is zeros with a warning),
  incompressible; inline data; reservations (zeros); reflink pointers into the reflink tree (indirect extents and
  indirect inline data). An extent whose checksum fails, or that cannot be decoded, becomes zeros and a warning says so.
* Symlinks, FIFO/device/socket entries (named "other"), hard links (the content is stored once by the blob store, the
  entry appears at each path), extended attributes (`<path>#xattr/<name>`, prefixes user. trusted. security.
  system.posix_acl_*).
* Named closed (reason in a warning, entry `bcachefs-volume`): encrypted volumes, several devices, volume not shut down
  cleanly (roots only in the journal), format version outside 1.0..1.4, big-endian, inode records older than
  `inode_v3`. The journal is not read.
* Timestamps and owners are not emitted.

Verified on four images written by the Ubuntu 6.8.0-155 kernel's bcachefs module in QEMU/TCG (`mkbcachefs.sh`):
a source tree of 115 entries (long names, symlinks including a 200-byte target, a hard link, a FIFO, a 700 KB
compressible file over several extents, a sparse file, random data) equals the extracted tree entry for entry (SHA-256,
link targets) on all four: (a) default crc32c; subvolume, snapshot that diverged from its source, `cp --reflink`, user
xattrs on a file and a directory; (b) lz4 + crc64; (c) gzip + xxhash; (d) zstd, 512-byte blocks, 64 KiB nodes, no
metadata checksum. Format version 1.4 only. **Not verified**: format versions below 1.4 (the kernel and tools used write
1.4), crc128 extent entries, encrypted volumes, multi-device, stripes/erasure coding, unwritten extents, the
`inode_v2` records of old images, volumes larger than a few hundred MB (checksumming is pure Python: crc32c about
10 MB/s).

## Fuzz

`bench fuzz bcachefs` was not run: the 128 MiB images exceed the tool's 2 MiB seed limit and the first 2 MiB hold no
B-tree node. Own in-process mutation instead (1-6 random bit/byte/8-byte overwrites on non-empty 4 KiB pages of image
a; superblock, tree load, every file read, inode/dirent/xattr lookups, 20 s hang limit): 332 runs in 200 s, 0
unexpected exceptions, 0 slow. Most mutations are stopped by the checksums, as intended.

## ZFS: RAID-Z, mirrors, several top-level devices, gang blocks

`fs7_zfsset.py` (handler `zfs-vdev-set`, member `FBZFSSET` made by the sibling hook; `fs6_lvmset.join_entries` now calls
`fs7_zfsset.join_entries` after its own LVM grouping, because the engine hook list is outside the lane) reads a pool kept
in several device files: labels give each file's leaf guid and the `vdev_tree`; top-level vdevs are disk, file, mirror or
raidz (1/2/3). `fs6_zfs._Pool.raw_block` now tries up to three DVAs (ditto copies, mirror sides), checks each against the
block checksum, and assembles gang blocks (512-byte header of three child pointers, parent checksum over the joined
children). RAID-Z maps a block to columns with the OpenZFS rule (start column `(offset>>ashift) % disks`, q/r split of the
data sectors, wrapped columns one row lower, RAID-Z1 swap at 1 MiB); a single missing data column is rebuilt from P parity.
A mirror needs no set: either device file alone reads whole.

Verified against pools written by the Ubuntu 6.8 kernel module (zpool 2.2), compared with the source tree's hashes:
raidz1 (3 devices), raidz2 (4), raidz3 (5, not committed), a two-device stripe, mirror (each side alone), a single device
with every block over 8 KiB forced into a gang block (16 gang reads seen), raidz1 with one device missing (parity rebuild).
Tests `tests/test_fs7_zfsset.py` (10), fixtures `zfs7_*` (see the fixtures README).
**Not done**: Q/R parity rebuild (two or three missing columns are named, not guessed), draid, RAID-Z expansion, encrypted
pools, log/cache/special vdevs beyond what fs6 handled.

## LVM2 thin volumes and snapshots

`fs7_lvmthin.py`, called by `fs5_lvm.plan_volumes` for volumes that were closed: a `thin` segment resolves its pool's
hidden metadata and data volumes, reads the pool superblock (crc32c xor 160774), walks the two-level B-tree (node crc32c
xor 121107, block number checked) from the device id to its virtual-to-data-block map; unmapped blocks read as zeros. A thin
snapshot is another device id. A classic `snapshot` segment reads the `SnAp` exception store of its cow volume
(an invalidated store is refused) and serves each chunk from the cow volume or the origin. Damaged metadata closes that one
volume with a named warning. Pool volumes stay named "other" (they hold metadata only). Verified on one image written by
lvm2 2.03.16 and the Ubuntu 6.8 device-mapper (`mklvmthin.sh`): two thin volumes, a thin snapshot taken before writes,
and an ext2 volume with a classic snapshot; every volume's file hashes match what the kernel mounted.
Tests `tests/test_fs7_lvmthin.py` (7). Own mutation fuzz of the pool metadata, cow header and PV header, see the fuzz line
in the report. **Not done**: thin pools across several PV files (`fs6_lvmset` path is unchanged), snapshots of snapshots
with thin-of-thin external origins, thin metadata spanning several runs beyond what `Runs` handles (it does), cache pools,
mirror/raid LVs.

## APFS snapshots: blocked

`apfs.py` reads the current tree only. Reference images with snapshots cannot be produced here: Ubuntu's `apfsprogs`
(`mkfs.apfs`, `apfsck`) is only in apt, not installed, and writes empty volumes; no writer of snapshots (the Linux apfs
driver, macOS `tmutil`/`diskutil`) exists in the WSL kernel or on this Windows machine. Writing the reader without a
tool-made image would be unverified guesswork, so it was not started.

## Not done

* ext4 fscrypt names stay closed (ciphertext without the key).
* bcachefs: journal replay (unclean volumes), several devices, encryption, format versions other than 1.4 checked.
* Speed: crc32c/crc64/xxhash are pure Python; each fixture scan takes 25-35 s on the loaded machine. ZFS set tests take
  20-60 s each for the same reason.

Fuzz (LVM thin/snapshot): own in-process mutation of the pool metadata blocks, the snapshot header/exception area and the PV header (1-6 byte overwrites): 120 runs, 0 exceptions. ZFS set and RAID-Z: covered by tests with a damaged device, truncated device and missing devices; bench fuzz not run (images are 64 MiB, over the tool's seed limit).
