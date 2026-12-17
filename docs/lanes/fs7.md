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

## Not done (out of time in this pass)

* APFS snapshots (no tool here writes them), ZFS RAID-Z / mirror / gang blocks, LVM2 thin and snapshot volumes: not
  started. ext4 fscrypt names stay closed (ciphertext without the key).
* bcachefs: journal replay (unclean volumes), several devices, encryption, format versions other than 1.4 checked.
* Speed: crc32c/crc64/xxhash are pure Python; each fixture scan takes 25-35 s on the loaded machine (128 MiB image
  mostly carved by other handlers and the isolated subprocess). Smaller fixture images would shorten the tests.
