# Lane fs5: file system remainder, round 5 (branch u5/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Fixtures: `tests/fixtures/fs5/README.md`.

## Census

| item | state at start | now |
|---|---|---|
| squashfs 2.x/3.x little-endian `zlqs` variant (6 unblob samples) | no match (carved as zlib streams only) | **opened** (`fs5_squashfs_zlqs.py`) |
| LVM2 physical volume | named with VG / LV names | logical volumes lying wholly on the PV **opened as members** (`fs5_lvm.py`) |

## LVM2 logical volumes: opened as members (`handlers/fs5_lvm.py`, `handlers/fs3_volumes.py`)

The PV's metadata area is read with its circular buffer (wrap-around), the area header CRC and the text CRC are checked
(a mismatch leaves the PV named as before, with a warning), and the text metadata is parsed with a real tokenizer
(sections, integers, strings, nested lists, comments; depth, token and size limits). A visible logical volume is
opened as member `<vg>/<lv>.img` when every segment is `striped` with one stripe on this PV, the segments tile it from
extent 0 without a gap, and the extents lie inside the image. Adjacent segments are read as one run. The engine then
recurses into the member (ext4, ext2 ... opened). Volumes that cannot be read become `other` entries with a warning
that says why: thin pools and thin volumes, snapshots, mirrors, cache, VDO, striping over several volumes, a segment on
another physical volume, extents past the end of the image. Hidden (internal) volumes are counted in the metadata
(`hidden_volumes`), not listed.

Verified on lvm2 2.03.16 images (device-mapper active, ext4 written through the kernel): every volume's SHA-256 equals
`dd` of `/dev/<vg>/<lv>`, including a two-segment volume with a file crossing the segment boundary and a PV whose 8 KiB
metadata area had wrapped (126 metadata versions). Group spanning two PVs: each PV file opens the volumes that lie on it
and names the rest ("not in this file"). Not done: assembling one volume from several PV files (needs the engine's
sibling hook, `u5/engine`), thin/snapshot/RAID/cache volumes, `pvmove` in flight, a metadata area that was never
checksummed (old LVM1 format is not LVM2 and is not read). Thin pools are tested from synthetic metadata text only:
the reference script could not create one with this lvm2 version.

## Wear-levelled FAT dump without a partition table: opened (`handlers/fs5_wlfat.py`)

ESP-IDF's wear-levelling layer has no magic; `mcu_images.py` reaches it through the partition table. A raw dump of the
partition used to end as `data`. The new handler is a `zero_probe` handler (tried at offset 0 of a file nothing else
identified): it accepts a region only when the configuration at the end (CRC-32, size equals the region, 4096-byte page
and sector, 16-byte record) and one of the two state copies (CRC-32, page size, position count that fits the size)
agree, reading only the last few sectors. `extract` unwraps with `mcu_wl.unwrap` (rotation included) and runs the FAT reader on
the logical volume, so the volume's files are the dump's children (if no FAT can be read, the logical image is kept as
`wl-volume.img`). Verified on the partition `wl_fatfsgen.py` (ESP-IDF) wrote, and a
rotated copy from the `updateWL()` model of `test_mcu_wl.py` (the same caveat as the mcu lane: the rotation is a model,
not a device dump). Not a carve target (`carvable = False`): inside a blob the end-of-region checksums cannot tell where
the partition starts.

## Not done in this pass (stays as in `fs4.md` unless noted)

* **HFS+ extended attributes and resource forks**: the reader is `handlers/hfsplus.py`, which is outside this lane's
  scope list; the change belongs there (attributes B-tree, fork entries as `name#..namedfork/rsrc`-style members).
* **bcachefs** (named-closed): the reference tools can format but not populate an image here (no `bcachefs` module in the
  WSL kernel or the VM's 6.8 kernel), so a reader could not be checked against an independent writer; format still moving.
* **ZFS** (named-closed): no pool could be created here without the OpenZFS module and `zpool` in a VM; a single-vdev
  reader (uberblock, block pointers, dnodes, ZAP, LZ4/LZJB) is a separate piece of work.
* **APFS snapshots**: `apfs.py` still reads the current tree only; no tool in the lane environment writes APFS volumes
  with snapshots, so a snapshot reader could not be verified.
* **ext4 fscrypt names**: unchanged (named-closed in round 4); the names are ciphertext without the master key.
* LVM2 volumes spanning several PV files need the engine's sibling hook (`u5/engine`).

## Fuzz (`python -m bench fuzz <handler> --seconds 120 --seed 1`)

| handler | seeds | executions | findings |
|---|---|---|---|
| `lvm2-pv` | 1 (`tests/fixtures/fs5/lvm_head.bin`, first 200 KiB of a PV) | 3 218 | 0 |
| `squashfs-zlqs` | 6 (the unblob fixtures) | 8 577 | 0 |
| `wl-fat` | 1 (`tests/fixtures/mcu/wl/wl_fat.img`) | 10 892 | 0 (a first run reported a TypeError: the harness's blob store has no directory, and the first version of the handler went through `mcu_wl._open_fat`, which calls `store.path`; the handler now runs the FAT reader directly) |

The compressed LVM fixtures are not found as seeds by the fuzz tool (it scans raw files), hence the uncompressed head.

## squashfs `zlqs` (little-endian vendor variant): opened (`handlers/fs5_squashfs_zlqs.py`)

The six "non-standard little endian" samples of unblob's squashfs set (SquashFS 2.0, 2.1 and 3.0, 4 of them with 1 KiB, 4
KiB or no padding) differ from the standard images in the magic only: `zlqs` (the byte-reverse of `sqlz`, which the
big-endian samples already carried and the legacy reader already listed). The superblock and the rest are the 2.x/3.x
layout `squashfs_legacy.py` reads. The handler checks the superblock and the first inode-table block exactly as for other
vendor magics, then reads the image with the legacy reader from a temporary copy whose magic is replaced. Verified: all 6
samples give the file hashes unblob extracts (apple1-4.txt; apple.txt and cherry.txt), no carved zlib streams remain.

Change outside the lane's scope that would make the handler unnecessary: add `b"zlqs": (False, True)` to
`squashfs_legacy.MAGIC_ORDER` (the `squashfs` handler's magics derive from it) and `b"zlqs"` to the little-endian tuples in
`squashfs_v1.py` (`LITTLE_MAGICS`), `salvage/report.py` and `fs_a.SquashfsLegacy`. The handler here works without it.
