# Lane fs5: file system remainder, round 5 (branch u5/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Fixtures: `tests/fixtures/fs5/README.md`.

## Census

| item | state at start | now |
|---|---|---|
| squashfs 2.x/3.x little-endian `zlqs` variant (6 unblob samples) | no match (carved as zlib streams only) | **opened** (`fs5_squashfs_zlqs.py`) |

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
