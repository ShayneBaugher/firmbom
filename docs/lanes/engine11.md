# Round 11, lane u11/engine: generic carve cost and multi-file sets

## 1. Carve scan skips runs of one repeated byte; a volume is not reported twice

Reproducer: `truncate -s 256M e.exfat; mkfs.exfat -q -c 512 e.exfat` (an empty volume). Before: 87-119 s on the loaded machine, two
`exfat` nodes. Profile: 82 of 87 s in `bytes.find` (11,277 calls) inside `Extractor.carve`, run twice (the file, then the carved
copy). A magic with zero bytes in it is slow to search for in zero-filled data (2.5 s per 16 MiB window for the 295 carvable
magics together). After: 1.8 s, one node.

* `salvage/runs.py::scan_spans(buf)`: blocks of 4 KiB made of one repeated byte whose neighbour blocks are the same byte are left
  out of the magic search; 64 bytes are kept on each side of every run (the longest carvable magic is 20 bytes), so a magic that
  begins or ends at the edge of a run, or straddles two runs of different bytes, is still found. `Extractor.carve` calls
  `buf.find(magic, lo, hi)` for each span, in the same magic order, so candidates, their per-offset handler order and the
  `limits_hit` messages are the same for any window without runs. Exact: no carvable magic is a single repeated byte
  (`test_no_carvable_magic_is_one_repeated_byte`; `carve` turns the skip off if one is ever added), so no hit can lie inside a
  run. `test_spans_find_what_the_whole_buffer_holds` plants magics at run edges in 40 random buffers and compares hit lists.
* The second `exfat` came from the start-only salvage (`salvage/startonly.py`) finding the backup boot region at 0x1800 of a volume
  the handler had already accepted but could list nothing from (`unextracted`: "exfat image accepted, but no file could be
  read"). `_carve_children` now drops a match of the same format as the node's own volume format (`FS_TAIL_FORMATS`) when the
  node is `unextracted`, at offset > 0; if nothing is left it returns. A volume at 0 that the handler could open is never
  here (it returns before carving), so the rule only touches a named-but-closed volume. The node keeps its reason; it no longer
  has the 6144-byte "gap" the backup region produced.

Byte identity: 69 existing fixture files (eng3/4/5/9, fs5, fs10, disks: tars, sparse images, zips, PE/EFI, codec containers) were
scanned before and after; the sha256 of every node (all fields, JSON, sorted keys) is the same for all 69
(`D:\firmbom-work\u11\dl\engine\scripts\scanh.py`; `stats` excluded: its timings differ between two runs of the same code).

## 2. Btrfs device sets: `handlers/eng11_btrfsset.py`

The engine member hook (`Engine._sibling_entries`, entry "btrfs device set") groups the files of one directory by btrfs `fsid`
(superblock at 64 KiB: `_BHRfS_M`, bytenr field = 0x10000, checksum of bytes 32..4096 verified for crc32c, sha256, blake2b;
xxhash64 accepted on the magic and address alone), and for every filesystem whose superblock says `num_devices > 1` with two or
more files present writes `<label>.btrfsset` (`btrfs-<fsid[:8]>.btrfsset` when the label is empty or the name is taken):
`FBBTRSET`, u32 1, u32 count, count x u64 length, files byte for byte (the same envelope as `fs7_zfsset`; this is what
`fs11_btrfsset.py` of the fs lane reads). Member files get `meta["set_member_of"]`; the joined member has
`joined_from` and `split_kind: "btrfs"`. Files come in member-path order (devices are told apart by `devid`); two files with
one `devid` are both included with a warning, and the reader keeps the newer generation. A lone device is not joined (`btrfs.py`
names it as one device of an N-device filesystem). The joined member is limited by `max_container_bytes` like the other sets.

Verified on `mkfs.btrfs -M -d raid1 -m raid1` with two 128 MiB devices (btrfs-progs 6.6.3): the superblock facts and checksums
read from real devices (`tests/test_eng11_carve.py`), the join through a zip of the two devices plus an unrelated single-device
filesystem, a corrupt superblock and a lone device. The envelope bytes equal the two files. The reading of the set belongs to
`fs11_btrfsset.py` (fs lane); until it is merged the joined member is a leaf named `btrfs-device-set` only if that handler exists.

## Verified how

`tests/test_eng11_carve.py` (10), size ratchet, architecture, and the existing eng3-5/9/10, carve, lvmset, zfsset suites (206
passed, 2 skipped before the module split; ratchet and architecture re-run after it).

## Not done / not verified

* The carve skip is exact for any buffer; the dedupe of the exFAT backup boot region is specific to a node whose own volume
  format is in `FS_TAIL_FORMATS` and is closed. Other formats' backup structures (e.g. an NTFS backup boot sector in the last
  sector, a FAT backup at sector 6) were not run with an empty volume of each kind.
* Btrfs sets: only RAID1 was built here; RAID0/10/5/6 envelopes differ only in the files, not the join. Sets whose devices sit in
  different directories are not joined.
