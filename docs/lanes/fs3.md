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
