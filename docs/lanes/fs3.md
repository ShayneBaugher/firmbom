# Lane fs3: file systems and disk images, round 3 (branch u3/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Reference tools and large images live outside the
repository in `D:\firmbom-work\u3\dl\fs\` (`sq1/` squashfs 1.3r3 sources and images, `sh/` build scripts).

## Census (what the engine does with each format named in the plan, at the start of the round)

| format | state at start | this round |
|---|---|---|
| squashfs 1.0 | named, `Unreadable` (needed `unsquashfs`) | **opened** (`squashfs_v1.py`) |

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

## Not done in this round

Census items beyond squashfs 1.0 and yaffs1 (JFS/NILFS2/bcachefs/ZFS readers, btrfs send, ext journal replay, WIM LZMS,
LittleFS/SPIFFS OOB, EWF sets, LUKS/BitLocker naming checks) were not started; the two gap-table items were closed first.
