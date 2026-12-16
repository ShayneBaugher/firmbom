# Lane notes: harden (fuzzing every handler, engine limits, differential testing)

Branch `u2/harden`. Scope: handler fixes, `engine.py`, `salvage/steps.py`, `tests/test_hard_*`,
`tests/fixtures/hard/` (README there has the build commands), `bench/fuzzall/`.

## What was added

| Piece | Where |
|---|---|
| Structured fuzz driver over every handler (`python -m bench.fuzzall [handlers] --seconds N --seed S --out DIR [--seed-dir DIR...]`) | `bench/fuzzall/` |
| Differential runner (`diff.py list/fb/report`, `ref_run.py` for 7z, unblob and binwalk in WSL, `fb_one.py`) | `bench/fuzzall/` |
| Replay of findings in fresh processes (`replay.py`) and a pytest plugin that keeps the images tests build as seeds (`harvest.py`) | `bench/fuzzall/` |
| Engine limit and hostile-name tests | `tests/test_hard_engine.py` |
| Defect, codec and EWF tests | `tests/test_hard_defects.py`, `test_hard_codecs.py`, `test_hard_ewf_segments.py` |

The fuzz driver subclasses `bench.fuzz.Fuzzer` (not edited). Differences: a fixed mutation schedule (truncation at
every header boundary, bit flips, length-field extremes at every offset, fills, repeat, nest, prefix, zero-extend) is
chained after the seeds, then random mutation; oracles are hang, memory, budget, path, crash, untyped and "partial"
(the handler finished with fewer members than a clean parse and said nothing); progress survives restarts
(`progress.json`). Seeds: the corpus and fixture seeds of `bench/fuzz.py`, plus `--seed-dir` (a directory of sample
files from which up to 8 seeds per handler are cut when the handler's probe accepts them at offset 0).

## Defects fixed (each has a `tests/test_hard_*` case)

Known from round 1:

1. LZH: a member whose CRC-16 mismatches is no longer emitted (typed `lzh-crc-mismatch`, warned).
2. `udf-unread` no longer claims offset 0 behind a 4096-byte header (any sector before the first BEA01 must be CD001).
3. EWF: `.E01 .E02 ...` (and `.EAA` ... after `.E99`) segments are joined from sibling files; md5 comes from a later
   segment; complete only if all chunks are present. Fixture: a 3-segment set built with libewf `ewfacquire`.

Found by fuzzing and by the engine tests:

4. cpio: modes wider than 16 bits (Windows `stat.S_IFMT` raises OverflowError) and signed/blank/underscore header
   fields (Python `int()` accepts them): digits-only parsing.
5. tar cut without end blocks, tar member cut short, asar data past a cut file: warned instead of silent.
6. lzop: damaged header or block raises ValueError (was IndexError/struct.error/LZOError); stored Adler-32/CRC-32 of
   each block is checked (verified against real lzop 1.04 output with adler, crc32 and filter); lz4 unknown frame
   raises ValueError.
7. `squashfs-legacy` fallback imported names that do not exist (dead path).
8. Salvage transform passes over uniform data (zeros/0xFF) cost a full-size XOR-key pass each: 48 MiB zero member
   25.7 s to 8.4 s. Header-less raw-deflate guesses were capped only by the container budget: the 6 MB
   `zero_edited.zip` took 130 s; they are now capped at max(64 MiB, 50 x input) and skip 64-byte fill runs (5 s).
9. Engine: a container handler that returns no members and no warning now reports "container yielded no members".
10. yaffs2: an object header's size claim is charged to the budget before the hole is written (6 KB input hung).
11. burn (short `.wixburn` section), izpack/zip (central directory naming zip version 8.4 raised NotImplementedError),
    qnx-ifs (32-bit mode OverflowError): typed outcomes.

Found by the differential run (all checked against 7z/unblob output):

12. v7 tar (no `ustar` magic) is identified at offset 0 by checksum plus printable name and octal fields
    (`zero_probe` attribute read by `Engine._identify_at`; text and noise are not mistaken for tar).
13. Big-endian Minix v1/v2/v3 volumes are read (they were named and skipped).
14. UFS2 and Solaris UFS1 directories: record format is decided by the record, not by the inode-format field Solaris
    reuses (3 images that read as empty now read).
15. yaffs2: every NAND geometry of the unblob set (page 2048-16384, spare 16-512, with/without ECC, both byte orders,
    spare-16 layouts with 14 tag bytes): 74 of 74 files now give the same file hashes as unblob (was 6 of 74).
16. zip members whose local header names another file than the central directory are read under the central name.

## Fuzz results

Four passes over every registered handler (172 listed): pass 1 used the corpus and fixture seeds only (97 handlers
had none and ran only their mutation schedule from nothing, i.e. not at all); passes 3 and 4 re-ran those 97 with seeds
cut from the unblob sample set and from 777 images harvested from the test suite (`bench/fuzzall/harvest.py`), which
left 49 without a seed.
Everything flagged "hang" or "memory" was replayed in a fresh process: all but one ran in under 0.5 s (machine load
stalls, not defects); the one real hang is item 10 and one CPU hang is item 8.

Not fixed (recorded, none is a crash or a hang):

- "partial" (silent short result): `compress` (LZW has no checksum, inherent), `tekhex`, `ti-txt`, `intel-hex`,
  `srec` and `boot` (end-record warnings belong to the `auto` lane), `cbfs`, `intel_ifd`, `littlefs1`, `spiffs`,
  `uf2` (probably an oracle artefact), `cisco-ios-payload`, `installshield-setup`, `sfx-overlay`,
  `tplink-safeloader`, `lz4-legacy`, `rpm`, `lzop` and `jffs2` (truncated at a member boundary).
- `squashfs`/`squashfs-legacy` "untyped": `Unreadable` when no unsquashfs/sasquatch exists. It is a typed engine
  outcome; the oracle does not know it.
- 49 handlers were never exercised for lack of a valid image: ace_named alz_named amlogic-upgrade apple-sparse
  arc_split axfs-unread bcachefs-unread broadcom-programstore bsd-disklabel bsdiff43 chd cso dex-embedded
  dmg-encrypted draytek-lz4 draytek-pfs dump ebl egg_named esp8266-image esp-partition-table f2fs fdt-fit
  huawei-update-app inno jfs-unread luks-unread lzf_blocks mds-unread nilfs2-unread nrg-unread pack200 parallels
  pkcs7-envelope qed rar-sfx reiserfs rockchip-rkaf rockchip-rkfw seama snappy vendor-boot vhd vhdx vma xfs
  zfs-unread zigbee-ota zucchini. They need seed images built with the vendor tools.

## Engine limits (tests in `test_hard_engine.py`)

Zip bomb, gzip/xz bombs, nested zips to the depth limit, a quine-style duplicate zip, 1500 members and the entry
limit, hostile and colliding member names (traversal, absolute paths, drive letters, backslashes, Unicode forms), symlink and hardlink loops, ten tiny inputs, determinism, no transform passes over uniform data, a
200 GiB sparse tar member (GNU and PAX, made with GNU tar 1.35) cut by the ratio budget in under a second.

Performance notes: `carve` over 48 MiB of one repeated byte costs about 5 s (about 900 `find` calls of the magic index);
each stored file costs about 10 ms on Windows (blob store `os.replace`), so 1500 members take 30 s.

## Differential testing

Sample set: the `tests/integration/*/*/__input__` files of the MIT-licensed onekey-sec/unblob repository (shallow
clone plus git-lfs inputs): 538 files, 157 MB, in `D:\firmbom-work\u2\dl\harden\samples\unblob` (not committed).
Reference tools in WSL `binsbom`: 7-Zip (`7z x`), unblob 26.11.26 (`unblob -e`), binwalk 2.3.4 (`binwalk -e`,
`--run-as=root`). Comparison is by sha256 of extracted regular files: a "gap" is a reference file whose hash is not
among firmbom's blobs.

Result (before the fixes above, then after): samples where the tool produced files / of those with a gap.

| tool | samples with output | gaps now |
|---|---|---|
| 7z | 188 | 25 |
| unblob | 433 | 137 |
| binwalk | 392 | 179 (not reliable: its output directories were contaminated by earlier samples; ignore) |

Gap table after the fixes (7z gaps are the strict ones; unblob lists more because it also writes `*.unknown`,
`*.padding` and carved chunks as files, which are not content):

| gap | cause | verdict |
|---|---|---|
| 7z: ELF/Mach-O/PE sections and PE overlays, MSI streams (`!AdminExecuteSequence` etc.) | 7z lists sections and OLE streams as files | by design, not content |
| 7z: truncated tar/sonos member (partial bytes) | firmbom warns "n of m bytes present" and keeps what it can prove | by design |
| 7z: NTFS `$MFT`-style metadata files | firmbom lists user files only | by design |
| 7z: bzip2 multi-stream (`collated.bzip2`) | 7z joins the streams in one file, firmbom keeps the two | same bytes, different split |
| squashfs v1.0 (2 images), 7z/unblob read | no pure-Python v1 reader, needs `unsquashfs`/`sasquatch` which is absent | closed in round 3 (u3/fs): `squashfs_v1.py`, checked against the real 1.3r3 mksquashfs, see `docs/lanes/fs3.md` |
| zip `colors_garbage.zip`: the zip behind a 1024-byte vendor-looking header | the vendor-header recogniser bounds the zip to 91 bytes | open (salvage), the first member is read from the carved tail |
| formats typed `data` that unblob reads: alpha_encimg, arc, autel, cromfs, dlink, hdr, hp, instar, lzfse, lzip, par2, qca_lzma, qnap, qnx_deflate (lzo/ucl), stuffit5 members, trx, uzip (zlib/lzma/zstd, FreeBSD compressed images), zstd with prefix/suffix (btrfs send streams: done, `fs3_btrfs_send.py`) | no handler yet | other lanes (codec, soc, android) or later; listed so they are not lost |
| binwalk: jffs2 old format, cramfs/romfs/UBI | 7z and unblob extract nothing either for `jffs2_old` (0x1984 nodes) | no reference |
| yaffs1 (`*.yffs`, `links.yaffs`, 5 samples) | yaffs1 tag format not implemented | closed in round 3 (u3/fs): `fs3_yaffs1.py`, checked against a real mkyaffsimage image, see `docs/lanes/fs3.md` |

## What could not be done

- No fuzzing of non-seekable input and no input larger than RAM (the engine always works from a file on disk).
- Handlers with no seed (list above) are untested by fuzzing.
- EWF segments are joined from sibling files on disk only; segments inside another container are joined by `fs3_ewf_set.join_entries` (round 3), which the engine still has to call next to the split-archive join.
- binwalk was compared but its extraction directories were reused between samples, so its column is not trusted.
- An empty zip (end record only) is typed `data`; a trailer-only cpio and a pax-header-only tar report an
  unextracted "bad header" (engine reports them, handlers do not accept zero members).

## Needs outside this lane

- `extract/base.py`: nothing. The `zero_probe` attribute is read with `getattr`, so `Handler` need not declare it;
  declare it there (default False) when convenient.
- `bench/fuzz.py`: seed selection scans every fixture per handler (minutes for all handlers) and two concurrent runs
  race on `data_root()/fuzz/seed-index.json`; set `FIRMBOM_BENCH` per run (bench/fuzzall does not touch the file).
- auto lane: end-record warnings for `tekhex`, `ti-txt`, `intel-hex`, `srec`.
- Handlers for the `data` formats in the table are new work (squashfs v1.0, yaffs1 and btrfs send streams were done in round 3).
