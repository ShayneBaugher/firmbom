# Lane notes: archive (unpack/archive)

## 1. Split and multi-part archives (`handlers/arc_split.py`)

**Opened.** `X.001 X.002 ...`, `X.part-aa ...`, `X.<archive ext>.aa ...` (byte concatenation) and spanned zip
`X.z01 ... X.zip` (central directory rewritten to absolute offsets, disk numbers zero; the 4-byte spanning marker at
the start of the first disk is dropped). Verified: the joined 7z, tar.gz and zip are opened by the ordinary handlers and
their members hash-compared with the payloads the sets were cut from (parts made by `7z -v`, `split`, `zip -s`).

**Named, closed.** Zip64 spanned sets (warning, not joined; not verified: no sample could be built small enough).
A set with a missing part (`missing part 2`) is reported and never joined. Old RAR volumes (`.r00`, `.partNN.rar`):
the RAR handler already follows them from disk; concatenation does not make a RAR, so they are untouched.

**How the parts are found.** A handler sees only its own blob. Two entry points:

* `ArcSplit` (handler): when the first part is read from disk under its real name (`firmbom scan acme.7z.001`), the
  siblings in the same directory are found and the joined archive is emitted as a member.
* `arc_split.join_entries(entries, blob_path, store)`: for containers whose members are parts (an unpacked vendor
  release, `scan_dir`). **Needs a 3-line engine hook** (lane salvage owns `engine.py`): call it in
  `Extractor._attach` (or just before) and append the returned entries; see `_JoiningExtractor` in
  `tests/test_arc_split.py` for the exact wiring, which opens split zip, 7z, tar.gz sets end to end via `scan_dir`.
  The same hook point would let the RAR handler find volumes inside extracted trees (today only from disk).

The result of a join is checked by the format that opens it (zip CRC, 7z CRC, gzip trailer), not by the joiner.

## 2a. Android backup (`handlers/arc_androidbackup.py`)

**Opened** (unencrypted, versions 1-5, compressed or not): the zlib stream is read to its end (Adler-32 verified), the
tar is emitted and opened by the tar handler. **Named, closed**: `AES-256` backups (version, PBKDF2 rounds in the
warning; the password is not known). Verified on a backup made by android-backup-extractor 1.2.0 (independent
implementation): the extracted tar is byte-identical to the one packed. Not verified on a backup produced by a phone.

## 5. Nested update packages (`handlers/arc_rauc.py`, `tests/test_arc_updates.py`)

Built with the official tools (Ubuntu archive): `cpio` for SWUpdate, `mender-artifact` 4.x, `rauc` 1.x. End to end through
`Extractor.scan`: **SWUpdate .swu** (cpio: `sw-description` + the squashfs image -> its files), **Mender .mender** (tar ->
`header.tar.gz` -> `header.tar`, `data/0000.tar.gz` -> `0000.tar` -> `rootfs.ext4` -> files) and **RAUC .raucb** already
opened; the file `etc/acme-release` is reached with the right SHA-256 in all three.

Gap found and fixed: a RAUC bundle is a squashfs followed by a CMS signature and an 8-byte size; the squashfs reader
left those 1299 bytes as an unexplained gap. `arc_rauc` (priority 65, start-of-file only) splits payload
(`<name>.squashfs`) and signature (`<name>.p7s`), the signature is recorded, not verified (no keyring). The verity
format (hash tree between payload and signature) is split the same way, the tree stays in the payload member (not
verified on a real verity bundle). Crypt-format bundles (encrypted payload) are not recognised.
SWUpdate signature files (`sw-description.sig`) and encrypted payloads are not examined.

## 4a. Delta and index files (`handlers/arc_delta.py`)

None can be applied without a base, so each is **named** (one `other` entry, metadata and a warning stating the base).

* bsdiff 4.0: control block (bzip2) decoded; add+copy lengths must sum to the new size (checked), least base size derived
  from the largest old offset. Verified against `bsdiff` 4.3: derived base size == the real base size (30000).
* VCDIFF (RFC 3284): window chain walked to exactly the end of the file; target size, base requirement, app header,
  secondary compressor. Verified against xdelta3 3.0.11 (target size and base size equal the real files').
* casync index (.caibx/.caidx): header, table tail marker/sizes checked; chunk count, chunk sizes, described size.
  Verified against casync (described size == tar size). The chunk store is separate, so contents are not read.
* Zucchini: header only (base size + CRC-32 of old/new); **not verified on a real sample** (no encoder built; layout from
  Chromium `components/zucchini/patch_utils.h`).
* ENDSLEY/BSDIFF43: magic + new size only; **not verified on a real sample**.
* Courgette: not named (no public header description was found; Chromium moved/removed `courgette/ensemble.h`).

## 4b. casync archives (`handlers/arc_catar.py`)

**Opened**: `.catar` (a `casync make x.catar dir` tree or single file): ENTRY/metadata/PAYLOAD/SYMLINK/FILENAME/GOODBYE items
walked with size, ordering and GOODBYE-tail checks; file contents hash-equal to the tree casync serialized (casync from the
Ubuntu archive). The format carries no per-file checksum, so contents are verified only through the framing. Damaged
archives keep what was read and warn. Layout read from casync's `caformat.h`.

## 2b. Named, not opened (`handlers/arc_named.py`)

| Format | Identified by | Why closed |
|---|---|---|
| ACE | `**ACE**` at 7, header CRC (low 16 bits of CRC-32) checked, version, flags (solid, multi-volume, SFX, locked...) | ACE 1.x/2.0 LZ77 decoder needs a verifiable reference; `acefile` is not installable offline here and no ACE encoder exists on Linux. **Not verified on a real sample.** |
| StuffIt (classic `SIT!`... with `rLau` at 10; v5 text header) | length field <= file size, entry count | methods 13/15 and encryption; **not verified on a real sample** |
| ALZ | `ALZ\x01` + `BLZ\x01`/`CLZ\x01` | no tool/sample; **not verified on a real sample** |
| EGG | `EGGA`, version 0x0100, header id | same; **not verified on a real sample** |
| ZPAQ | block locator tag + `zPQ`, level 1/2 | ZPAQL bytecode models; **verified on a zpaq 7.15 archive (level 2)** |

Probes are strict (CRC, lengths, reserved fields); random data behind the magic does not match (tests).

## 2c. lrzip (`handlers/arc_lrzip.py`)

**Opened**: lrzip 0.6 archives with an MD5 trailer, back ends stored (`-n`), LZMA, bzip2 and gzip (own rzip stream, token and
block-chain decoder; LZMA via the raw LZMA1 filter with the properties from the magic). Output must equal the stated size and the
MD5 stored in the archive, otherwise nothing is emitted and the warning says so. Verified against archives made by lrzip 0.651,
including 212000 bytes with long-range matches (SHA-256 equal to the input). **Named, closed**: encrypted archives (legacy AES and the
0.7 AES-GCM), LZO and ZPAQ back ends (no decoder), 0.5 and 0.7+ layouts (streaming blocks, filters; the 0.7 layout is in
`doc/magic.header.txt` but no 0.7 writer was available to verify), archives without MD5 (CRC variant), and multi-chunk archives
are decoded but only single-chunk ones were tested. Layout source: lrzip `doc/magic.header.txt` plus reading `runzip.c`/`stream.c`
for the token and block order (read, not copied).

## 2d. ZOO (`handlers/arc_zoo.py`)

**Opened**: methods 0 (stored) and 2 (LZH, the LHA -lh5- decoder), type 1 and 2 entries (long names, directories), deleted
entries skipped; every member accepted only when its CRC-16 matches. Layout from `zoo.h` as implemented by The Unarchiver's
XADZooParser (read for the layout). Checked against an independent reader: the fixtures (assembled by
`tests/fixtures/arc/zoo/make_zoo.py`, the -lh5- stream is LHA's) are listed and extracted byte-identically by `unar`/`lsar`.
**Named, unread**: method 1 (LZW, recorded as `zoo-unread`). **Not verified on a real sample**: no archive made by `zoo` itself.

## 4c. OSTree (`handlers/arc_ostree.py`, engine hook needed)

An OSTree repository is a directory of objects, so nothing in firmbom opened it (every `.filez`, `.dirtree`, `.commit` shows as
`data`). `checkout_entries(entries, blob_path, store)` rebuilds each commit's tree (refs under `refs/heads`, else every commit)
into `<repo>-checkout/<ref>/...` with modes, symlinks and directories. **Archive repositories are verified object by object**: commit,
dirtree and dirmeta must hash to their file names, and each `.filez` must hash (header + content, rule below) to its name; a
mismatch or a missing object is reported and that file is not emitted. Bare and bare-user repositories (`.file` objects) are opened
without the content check (the owner and mode live on the host file system, not in the blob) and the warning says so.
The file-object checksum rule (SHA-256 of `u32be len, u32 0`, the `(uuuusa(ayay))` header, then the content) was derived and confirmed
against objects written by `ostree` 2024. **Needs the same engine hook as the split archives** (call it from `_attach`, append its
entries); `tests/test_arc_ostree.py::_OstreeExtractor` is the wiring. Static deltas, summary files and remote-only objects are not read.

## 3. Pack200 (stays reported; `handlers/compress_extra.py` unchanged)

Decision: not feasible to do verifiably here. The JSR 200 unpacker is a band-coded format (BHSD integer codings, ~60 bands, adaptive
band-header coding, constant-pool, bytecode and attribute-layout reconstruction) that rebuilds Java class files; Apache Harmony's
pure-Java implementation alone is on the order of 10k lines. It has no checksum of its own: correctness is defined by
byte-identity with `unpack200` output, and no reference unpacker exists on the build machine (OpenJDK 21 removed `pack200`/`unpack200`
in JDK 14). Without an oracle a re-implementation could not be verified, so the handler keeps naming the archive with its version.

## Findings outside this lane

* `legacy_archives.py` (LZH) emits a member even when its CRC-16 fails (only a warning). Per "accept only verified results" it should
  record `lzh-bad-crc` and not emit; left as is because it changes existing behaviour and tests; a one-line change.
* The split-archive and OSTree hooks need `engine.py` (see sections 1 and 4c).

## Fuzzing

`python -m bench fuzz <handler> --seconds 60 --seed 1` (120 s for lrzip) ran for lrzip, android_backup, rauc_bundle, bsdiff40, bsdiff43, vcdiff,
casync_index, zucchini, catar, zoo and the named-only handlers; output under `D:\firmbom-work\ux\dl\archive\fuzz`. Findings: catar raised
OverflowError on a huge mode field (fixed, regression test `test_huge_mode_field_is_not_an_exception`); lrzip reported one "hang" (2073-byte
input) that, replayed alone, finishes in 2.4 s (harness contention while other processes ran), so not a defect. A run of `arc_split` was
not completed (the seed scan of corpus G is very slow); the handler only matches a first part read from disk by name.
