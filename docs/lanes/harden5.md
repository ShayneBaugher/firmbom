# Lane notes: harden, round 5 (fuzz and differential pass over the round 4 additions)

Branch `u5/harden`. Scope: `bench/fuzzall/`, `bench/fuzz.py`, `tests/test_hard_*`, `tests/fixtures/hard/`, handler and engine fixes.

## 1. bench.fuzzall over the round 4 handlers

Handlers added in round 4 after the harden lane branched (`cow`, `imgdiff`, `qcom-flash-set`, `android-sparse-set`, `jfs`,
`nilfs2`, `refs-unread`, `uefi-te`, `uefi-varstore`) and `wim` (which reads LZMS now): 120 s each, `--seed 1`, hang limit
10 s (`D:\firmbom-work\u5\dl\harden\fuzz`). Nine of them had **no seed** in the first run (0 executions): the committed
fixtures are gzip or xz files, in-memory builders or sets. Fixed in this lane:

* seeds committed under `tests/fixtures/hard/seeds/<handler>/` for `cow` (v2, v3), `imgdiff`, `android-sparse-set`,
  `qcom-flash-set`, `jfs`, `nilfs2`, `refs-unread`, `uefi-varstore`, `wim` (a LZMS image); how they were made:
  `*.bin.gz` written with `gzip.compress(..., mtime=0)` from the same builders and fixtures the unit tests use
  (`test_cod4_cow`, `test_cod4_imgdiff`, `test_eng4_sparseset`, `test_fs4_refs`, `fs2/jfs.head.xz`, `fs2/nilfs2.head.xz`,
  `real4/OVMF_VARS_4M.ms.fd.gz`, `fs4/wim_lzms.wim`); `tests/test_hard_seeds.py` checks each is accepted at offset 0.
* **set handlers could never match in the fuzzer.** `android-sparse-set` and `qcom-flash-set` match only a file named
  like a set member (`*_sparsechunk.0`, `rawprogram*.xml`) and join the parts beside it, but the fuzzer wrote every input
  to `.current`. `bench/fuzz.py` now has `SET_INPUT`: the input is written under the set-like name in `OUT/<h>/set/`, the
  committed parts (`tests/fixtures/eng4/`) are written beside it, and the probe's `siblings` are given to the handler as
  the engine does. Result: 5,700 and 6,800 executions with 5,500 and 2,700 matches (was 0).

Results: no crash, untyped exception, memory or budget finding in any of the ten. Details:

| handler | execs | finding |
|---|---|---|
| cow, imgdiff, android-sparse-set, jfs, nilfs2, refs-unread, uefi-te, uefi-varstore | 3,900 to 9,800 | none |
| qcom-flash-set | 6,800 | one `partial`: an XML cut mid-element listed the programs before the cut and said nothing. **Fixed in `soc_qcom_flash.py`** (a document that does not end with `</data>` now warns); regression test in `tests/test_hard_round5.py`. The same input to `qcom-flash-xml` was hidden by the opt-out list until now; it is no longer opted out. |
| wim | 228 (120 s), 263 (400 s, seed 2, hang limit 30 s) | one `hang` in the first run: replayed alone (`bench/fuzzall/replay.py`) it takes 0.4 to 0.8 s (4.4 s with process start); the machine was loaded. Not a hang. The LZMS image is slow (about 0.5 s per execution: pure Python decoding of 165 KB), so the schedule only reaches a few hundred inputs per run; a smaller LZMS seed would need `wimlib` to build. |

## 2. Per-handler opt-out for the `partial` oracle

`bench/fuzzall/driver.py` `PARTIAL_OPT_OUT` (name to reason): the oracle is not applied to the formats round 2-4 read one
by one and found to be noise: no end marker (`zstd`, `snappy`, `lz4-block`, `lz4-legacy`, `compress`), engine-warned
(`ar`), padding rules (`nxp-imx-ivt`), merged flash images (`esp-partition-table`), text cut at a line (`dbc`, `ldf`,
`a2l`, `arxml`, `tekhex`, `ti-txt`, `dcm`, `intel-hex`, `shell-installer`), record- or page-granular layouts (`cbfs`,
`littlefs1`, `spiffs`, `uf2`, `intel_ifd`, `sfx-overlay`, `tplink-safeloader`, `cisco-ios-payload`,
`installshield-setup`, `rockchip-idblock`, `esp8266-image`, `yaffs1`). `qcom-flash-xml` was taken off the list after the
finding above. New handlers are not on it: a `partial` there is a lead.

## 3. Hostile-input limits for the round 4 readers

`tests/test_hard_round5.py` (42 cases, about 7 minutes on the shared machine) in the shape of `test_hard_round4.py`
(it imports its helpers): JFS, NILFS2, WIM+LZMS, UEFI terse executable, UEFI variable store, Android COW v2 and v3,
imgdiff. Header words replaced by `0xFFFFFFFF`, `0x7FFFFFFF`, `0x80000000` (a sample; all with `FIRMBOM_HARD_FULL=1`),
cuts at header boundaries, the image repeated and buried under 14 gzip/zip layers, noise behind the first 48 bytes
(nothing may be unpacked from it). Plus:

* sparse sets: parts with absurd header words, cut parts, identical parts, 40 parts, empty parts;
* Qualcomm packages: huge, zero and negative sector counts and starts, 10 hostile file names (traversal, absolute,
  drive letters, NUL, device names, 300 dots), 20,000 program rows, an entity-expansion bomb, 5,000 nested elements, an
  external DTD; nothing outside the package directory is read.

No product defect was found by these. The time limit is 90 s per scan: with five lanes scanning, one 2 MiB scan took 76 s
(each scan starts a worker process; the same scan alone takes 3 s).

## 4. Differential against unblob 26.11.26 and 7-Zip

Corpus of round 2 (538 files of unblob's integration inputs; reference output reused, `ref.json`), firmbom run again on
this branch (`bench.fuzzall.diff fb`, no error and no scan over 60 s). Counted by sha256 of regular files.

| tool | samples with output | gaps round 2 | round 4 | now |
|---|---|---|---|---|
| 7z | 188 | 25 | 22 | 22 |
| unblob | 433 | 137 | 128 | 119 (50 once its chunk files `.unknown`, `.padding` and carved media/binary chunks are ignored) |

New regression-class finding, fixed: **`malformed_valid.ar`** (a file that starts with `!<arch>\n` but whose first
member header is not an ar header, followed by a valid ar): the leaf name `ar` ended the scan, so the valid archive
behind it was never carved and nothing was reported. `engine.py` now carves a file with the ar magic when no handler
matched at offset 0. Test: `test_ar_magic_with_a_bad_first_header_still_carves_a_valid_archive_behind_it`.

Remaining gaps, read one by one; none is a crash or a silent loss firmbom could read:

| gap | verdict |
|---|---|
| `.unknown`, `.padding`, carved `.elf`/`.macho`/`.png`/`.jpeg`/`.gif`/`.webp`/`.wav`/`.qoi` chunk files | not content |
| 7z sections of ELF/Mach-O/PE, MSI streams (`!AdminExecuteSequence`...), NTFS `$` metadata, NSIS plug-ins | by design (round 2) |
| kernel ELF `initramfs` section (3 samples) | firmbom carves the gzip inside it and lists the cpio and its files (same sha as unblob's) |
| squashfs v2/v3 little-endian non-standard (6), lvm2 volumes (2), btrfs_stream v2 encoded writes (5) | u5/fs lane (squashfs, lvm2) or closed by design (compressed extents) |
| `uzip` (4) | firmbom decodes the whole image; the tools write only the stored blocks |
| encrypted or key-dependent: alpha_encimg, dlink (3), engenius, qnap (2), autel, xalz, rar encrypted | closed by design |
| minifs, moxa frm, instar bneg, stuffit5 | no public layout; named |
| lzop `multi-file` (8 samples) | `lzop.py` joins the files of a multi-file stream into one member (the decision of an earlier round); unblob writes `lorem.txt` and `big256k.txt` separately. Same bytes, different split. Splitting by the lzop header name would be better for an SBOM; not done |
| `multi-volume-digit(-hash).tar` | the tar holds `multi-part-file.gz.01` and `.02`; firmbom decodes part 01 alone (41 of 47 bytes) because joining members of one archive needs the engine's joined-member hook (u5/engine lane) |
| `apple1.padded.z` | an LZW stream has no end marker: the 16 zero bytes behind it decode as NULs (firmbom 21 bytes, unblob 20, true output 7); not trimmed because a real file may end in NULs |
| `fruits.old.padded.arc` | the `arc` magic is a single byte and cannot be carved |
| `sample.truncated.zlib` | a truncated zlib stream gives no checksum to verify the 28 decoded bytes; named, not emitted |
| `ext4_fscrypt` `secret/` | unblob writes the ciphertext files; firmbom names the encrypted directory |

Round 4 fixtures (`tests/fixtures/{cod4,eng4,fs4,real4}`, 28 files, reference by 7z and unblob in WSL, `fx5-*` in the
download directory): all gaps are the by-design classes above (bsdiff streams of a delta that needs its base, TE sections,
sparse parts expanded alone by the tools while firmbom joins the set, encrypted names).

## Not done / for the coordinator

* The two `bench` seed-selection costs of round 4 remain (a cold seed index took more than 15 minutes under load); the
  index is rebuilt for every new handler. Not changed.
* A smaller LZMS WIM seed (wimlib is not installed in WSL here).
* Differential of the committed fixtures added by round 5 lanes: run after the coordinator merges them.
