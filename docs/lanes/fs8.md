# Lane fs8: file system remainder, round 8 (branch u8/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Fixtures: `tests/fixtures/fs8/README.md`.

## ZFS RAID-Z: Q and R parity (`handlers/fs8_raidz.py`, used by `fs7_zfsset.MultiPool._raidz`): opened

Was: one missing data column was rebuilt from P; two or three missing columns were named closed. Now every missing data
column is rebuilt from the surviving parity columns, as many columns as parity columns survive (raidz2: two disks absent,
raidz3: three). Arithmetic from OpenZFS `vdev_raidz.c` (read to learn it, nothing copied): over GF(2^8) with polynomial
0x11d, with the data columns zero-padded to the parity column length, P = sum d_j, Q = sum 2^(n-1-j) d_j, R = sum
4^(n-1-j) d_j. The contribution of the columns that are present is removed from each used parity column and the small square
system is inverted over GF(2^8) once per block; the block-pointer checksum (fletcher4 / SHA-256) still decides whether the
result is used. A block with more missing columns than surviving parity stays named closed.

Verified on pools written by the Ubuntu 6.8 kernel's OpenZFS 2.2 module and compared with the source tree's hashes:
raidz2 (4 devices) with devices {1,2}, {1,3}, {3,4} absent; raidz3 (5 devices) with {1,2,3}, {2,4,5}, {2,5} absent (every
file equals the source). The generic solver is also checked against a direct encoder for P, P+Q, P+Q+R, shortened columns and
missing parity columns (`tests/test_fs8_raidz.py`, 19 passed together with the size/architecture ratchets).
**Not done**: draid, RAID-Z expansion, encrypted pools; a pool with fewer than two device files present is still named
(no set can be formed: one file alone).

## LVM2 thin volumes across several PV files (`handlers/fs6_lvmset.py`, `_attach_thin`): opened

Was: in a volume group kept in several physical-volume files, thin volumes and thin snapshots were named closed. Now
`LvmSet.extract` gives every readable volume its runs (offsets in the envelope, adjacent runs merged) and lets
`fs7_lvmthin.attach` open the thin volumes and classic snapshots that depend on them, so a pool whose data or metadata
volume lies in another file than the thin volume's metadata opens. Damaged pool metadata still closes only that volume.

Verified on two PV files written by lvm2 2.03.16 and the kernel device-mapper (WSL loop devices): a 10 MiB pool whose data
volume spans both files (the thin volume's blocks reach past the first run: largest data offset 8 MiB against a first run of
7 MiB), thin volume `thin1` (ext2) and thin snapshot `thinsnap` taken before a 7.5 MB file was removed: the files of both
equal what the kernel mounted (`tests/test_fs8_lvmthinset.py`, 3). With the second file absent the volumes are named, not
guessed. **Not done**: cache pools, mirror/RAID LVs, thin-of-thin external origins (as in fs7).

## bcachefs: journal replay for volumes that were not shut down cleanly (`handlers/fs8_bcachefs_journal.py`): opened

Was: named closed ("roots are only in the journal"). Now, when the superblock is not marked clean (or has no `clean`
section), the roots and the newest updates are read from the journal:

* journal buckets from the superblock's `journal` / `journal_v2` field, bucket size from the member table (v1 or v2);
  each `jset` is found at a block boundary, checked (magic, checksum type from its flags, checksum), duplicates ignored;
* replay starts at the newest flush `jset`; newer non-flush ones and those below its `last_seq` are dropped; a gap of
  missing sequence numbers is warned about;
* the latest `btree_root` entry per B-tree is its root; `btree_keys` entries of level 0 are applied in journal order and
  are newer than every node key (the extent painting and snapshot picking of `fs7_bcachefs_vol` already order by sequence);
  entries of a level above 0 (a node split, a new root) are merged into the interior node whose position range holds them
  (a later key at a position replaces an earlier one, deletions remove) while the tree is walked, which also fixes the
  stale-pointer case for interior nodes of clean volumes;
* a bset whose journal sequence is newer than the newest flushed `jset` is ignored, and a torn bset after the last good one
  stops that node's reading (counted and warned), as the kernel's recovery does.

Named closed with the reason: a journal sequence blacklist (superblock field or `blacklist` entries: an earlier recovery has
happened), an encrypted journal, no flushed journal entry found. A clean volume whose `clean` section is hidden replays from
its journal and yields the same tree (`test_fs7_bcachefs.py`).

Verified on two images written by the Ubuntu 6.8.0-155 kernel's bcachefs module in QEMU/TCG and powered off without
unmounting (a: crc32c, 4096-byte blocks; the kernel logged a B-tree node write failure while the machine lost power; b: 512-byte
blocks, lz4, crc64): after a 115-entry tree, overwrites, a removal, a rename, new files and a 1,200-file burst that split an
inode node, the extracted tree (1,325 entries) equals the source tree with the same changes applied on the host, entry for
entry (SHA-256, link targets). The disk's nodes alone give 357 (a) and 16 (b) inodes with a stale size; the journal corrects
them (`tests/test_fs8_bcachefs_journal.py`, 14 passed with ratchets). **Not verified**: journals with several journal
devices, a journal that wrapped around its buckets, sequence blacklists (named, not read), format versions below 1.4,
`overwrite` and `write_buffer_keys` entries (ignored: they concern allocation btrees the reader does not use), unclean
volumes with encryption, crc128 / `inode_v2` keys inside the journal.

## APFS snapshots: still blocked

No tool in the lane environment writes APFS volumes with snapshots (`apfsprogs`' `mkfs.apfs` writes empty volumes, no
snapshot writer exists on Linux or on this Windows machine). A reader written without a tool-made reference would be
unverified guesswork, so `apfs.py` is unchanged.

## Fuzz

In-process mutation (1-6 random bit/byte/8-byte overwrites per run, 60% of them inside the journal buckets; replay, tree load,
file reads, inode and directory lookups; 20 s hang limit): `bcachefs_unclean_a` 211 runs, `_b` 219 runs, 200 s each, 0
unexpected exceptions, 0 slow. `bench fuzz` was not run: the 128 MiB images exceed its 2 MiB seed limit and no handler was
added (the journal is part of `bcachefs`). The RAID-Z solver has no handler of its own; it is covered by the encoder/decoder
property tests and by the damaged/truncated-device tests of `test_fs7_zfsset.py`.

## Not done

ext4 fscrypt names, bcachefs several devices and encryption, ZFS draid and encrypted pools, APFS snapshots (see above).
Speed: pure-Python checksums make each bcachefs and ZFS-set test 10-60 s on the loaded machine.
