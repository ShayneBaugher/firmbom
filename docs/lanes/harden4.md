# Lane notes: harden, round 4 (differential and fuzz pass over the grown handler set)

Branch `u4/harden`. Scope: handler fixes, `bench/fuzzall/`, `tests/test_hard_*`, `tests/fixtures/hard/`.

## 1. bench.fuzzall over every handler

252 registered handlers, 40 s each, `--seed 1`, four parallel shards (`D:\firmbom-work\u4\dl\harden\fuzz\s0..s3`), then a
second pass over the 63 handlers that had no seed in the first (cut from the test-suite captures of rounds 2 and 3,
`bench.fuzzall.capture`, and from the 777 harvested test images), two shards, `fuzz2`. The seed index was warm
(`D:\firmbom-bench\fuzz\seed-index-v2.json`; the first process rebuilt it for the handlers added since round 3, 100 s).

Findings, all replayed alone in a fresh process (`bench/fuzzall/replay.py`):

| kind | count | outcome |
|---|---|---|
| hang | 53 | 50 replay in under 0.6 s (the machine was running other scans); `android-zip` 3.8 s, `ubifs` 2.9 s, `fat` 3.6 s alone are slow but bounded. None is a hang. |
| untyped | 5 | `lzop` (real, fixed); `pdx` and `swupdate` (oracle artefact: the driver's `NullStore` has no root, those two handlers read their members back from the store; the real engine does not raise); `squashfs` and `squashfs-legacy` (typed `Unreadable`, as in round 2) |
| memory | 1 | `wince-b000ff`: a 16 KB file claimed a 1 GiB image and the handler allocated it (fixed) |
| crash (fuzz2 untyped) | 2 | `elf-appended-zip` probe `struct.error` on cut ELF headers (fixed) |
| partial | 24 | listed below |

"partial" (silent short result of a truncation) was looked at one by one; none of the round 2-3 ones is a defect:
`zstd`, `snappy` and `lz4-block` cut at a frame/chunk boundary are complete streams (no end marker exists to say more
follows); `ar` is warned by the engine ("container yielded no members", the oracle runs the handler alone);
`nxp-imx-ivt` keeps its deliberate "under 4 KiB short is builder padding" rule and records the tail in
`nxp_unstored_tail`; `esp-partition-table` records absent partitions on purpose (merged flash images); `qcom-flash-xml`,
`dbc`, `ldf`, `a2l`, `arxml`, `tekhex`, `ti-txt`, `dcm` are text formats cut at a line boundary. Older, unchanged from
round 2: `cbfs`, `littlefs1`, `spiffs`, `uf2`, `intel_ifd`, `compress`, `lz4-legacy`, `sfx-overlay`,
`tplink-safeloader`, `cisco-ios-payload`, `installshield-setup`, `shell-installer`, `rockchip-idblock`, `esp8266-image`,
`yaffs1` (cut at a page boundary).

Fixes (each has a case in `tests/test_hard_round3.py`, with the finding kept under `tests/fixtures/hard/found/`):

1. `lzop`: a stream cut after a block's uncompressed length, or inside a stored checksum, raised `struct.error`; now a
   typed `ValueError`. The probe's size walk returns None the same way.
2. `elf-appended-zip`: probe read past a cut ELF header and used program-header entries smaller than their layout.
3. `wince-b000ff`: the image length is charged to the output budget before `bytearray(ilen)`.

## 2. Differentials (unblob 26.11.26 and 7-Zip, WSL `binsbom`)

Sample set as in `harden.md` (538 files of unblob's integration inputs, reference output reused from round 2:
`ref.json`; firmbom re-run on the current branch). Comparison by sha256 of regular files.

| tool | samples with output | gaps in round 2 | gaps now |
|---|---|---|---|
| 7z | 188 | 25 | 22 |
| unblob | 433 | 137 | 128 (92 once unblob's own `.unknown`/`.padding` chunk files are ignored) |

29 samples closed since round 2 (arc, hp bdl/ipkg, instar, trx, xiaomi hdr, lzfse, lzip, qnx_deflate, cromfs,
squashfs v1.0, yaffs1, bzip2 collated; rounds 2-3 handlers). Regressions found and fixed here:

* 17 lzop samples (`filter` variants, 1 to 2 members each): the merge of two lzop rewrites checked the block checksum
  before the lzop filter was undone; lzop sums the data after unfiltering (verified with real `lzop 1.04 --filter=1`,
  fixture `found/lzop-filter1-adler.lzo`).
* `ar` behind a pad (`durian.padded.ar`): `ar` was not carvable. Now carvable, with the first member header's numeric
  fields checked (decimal digits or blanks), so a bare `!<arch>` string in data still does not match.

Remaining gaps (by class; none is a crash, a hang or a silent loss of data firmbom could read):

| gap | verdict |
|---|---|
| 7z/unblob chunk files: `.unknown`, `.padding`, carved `.elf`/`.fat`/`.ubi`/`.macho`/`.png`/`.jpeg`/`.gif`/`.webp`/`.wav`/`.qoi` of a larger carve | not content; media chunks are not firmware members |
| 7z: ELF/Mach-O/PE sections, MSI streams, NTFS `$` metadata, NSIS plug-ins | by design (round 2) |
| `uzip` (zlib/lzma/zstd), 4 samples | firmbom decodes the image faithfully (75 MB sparse ext image); unblob and 7z write only the stored blocks (458752 bytes) without the holes; different bytes by design |
| squashfs v2/v3 non-standard, little endian (6 samples) | no reader for v2/v3 without `sasquatch`; named, not opened |
| `btrfs_stream` v2 with lzo/zstd encoded writes (4) | encoded writes stay closed (compressed extents) |
| alpha_encimg, dlink (encrypted, fpkg, shrs), engenius, qnap, autel, xalz decrypted/decompressed outputs | key- or vendor-algorithm dependent: closed by design |
| minifs, moxa frm, instar bneg | proprietary layouts without a public specification |
| lvm2 multi-PV (`bigdata.img` across two PVs) | one logical volume spans both PVs; firmbom opens each PV separately |
| `fat`/`ubi` truncated | unblob also writes the truncated-region chunk file; the readable part is read |

## 3. Limits tests for the round 2-3 readers

`tests/test_hard_round4.py` (43 cases, about 4 minutes on the shared machine): for APK signing blocks, FIT (plain and
external), DLT, MDF3, MDF4, f2fs compression, btrfs send, ext journal replay, ChromeOS kernel partitions and Mender
artifacts, each starting from a committed fixture:

* header words replaced by `0xFFFFFFFF`, `0x7FFFFFFF`, `0x80000000` (a deterministic sample by default; every word of
  every header region with `FIRMBOM_HARD_FULL=1`; the 16 and 128 MiB images only in a full run);
* cuts at header boundaries;
* the image repeated twice (a duplicate that must not recurse) and buried under 14 layers of gzip and zip;
* noise behind the first 48 bytes of the image (must not match);
* hostile and colliding member names (traversal, absolute paths, drive letters, case collisions, duplicates) inside a
  Mender artifact, an APK zip and a btrfs send stream.

Each scan must finish in bounded time, record no crash class in warnings or `stats.errors`, keep every node path
relative and free of `..`, and stay under the byte budget. No product defect was found by this battery (the three real
defects above came from the fuzz pass); the first runs failed only on the 12 s limit when the machine was loaded, so
the limit is 40 s. Full runs: `FIRMBOM_HARD_FULL=1 python -m pytest tests/test_hard_round4.py`.

## Not done / notes for the coordinator

* The fuzz oracle's `partial` check cannot tell a cut at a record boundary from damage for streams with no end marker;
  its output for `zstd`, `snappy`, `lz4-block`, `ar` and the text formats is noise. Suggest a per-handler opt-out list
  in `bench/fuzzall/driver.py`.
* The driver's `NullStore` makes `pdx` and `swupdate` raise (they reread members from the store).
* `bench/fuzz.py` seed selection still rescans every fixture per handler and is slow on a loaded machine (100 s for a
  cold index, minutes per handler for shards that start together); not changed (outside scope).

## 4. Differential on every committed fixture

558 files of `tests/fixtures` (64 B to 8 MiB, no text, no `hard/seeds`; the two 200 GiB sparse tar fixtures were left
out of the reference run: 7z and unblob try to write 200 GiB), 7z and unblob (same versions) against firmbom on the
current branch. Reference tools produced files for 240 (7z) and 264 (unblob) of them.

| | gaps | of which only chunk files (`.unknown`, `.padding`, carved sub-streams) |
|---|---|---|
| 7z | 36 | 0 (7z lists sections and OLE streams, symlinks as files) |
| unblob | 50 | 18 |

All remaining gaps were read one by one; none is lost firmbom content:

* 7z lists ELF/Mach-O sections (about 20 binaries), the archive symlink targets of RAR as files (`testlink`,
  `ファイル`), the data of PPMd 1 GiB models (firmbom names it: "PPMd model memory 1024 MiB exceeds the 64 MiB limit"), and
  bsdiff/vcdiff/lrzip/payload parts as separate streams.
* unblob writes decompressed sub-streams of its own carves (`.Z` without the tar padding: 10233 against 10240 bytes,
  lzip/lz4/zstd members, qcow2 zstd clusters, `bzip2.uncompressed` of a bsdiff) which are the same bytes as firmbom's
  member or the member's parent.
* `rar5_solid_window_history.rar`: unblob's `first.bin` and `shrink.bin` differ from firmbom's. libarchive's `bsdtar`
  (the test's origin) gives firmbom's hashes; `unar`, which unblob uses, reports "Wrong checksum" for them. firmbom is right.
* `ext_jrn`: `a.txt` and `c.txt` differ because firmbom replays the committed journal transactions (unblob reads the
  pre-replay blocks).
* `lvm2` `vol_pv`: the logical volumes `data.img`/`root.img` of a PV are not opened by firmbom yet (u3/fs notes).
* `wl_fat.img` (wear-levelled FAT, 6 files): unblob reads it; firmbom names `data`. For the mcu lane.
* `hfsplus_zlib.dmg.gz`: extended attribute and resource-fork streams listed by unblob as files; firmbom keeps no
  forks as files.
* The first fixture of the list had a byte-order mark in front of its path (tool artefact, not a product error).