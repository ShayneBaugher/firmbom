# Round 6, lane u6/aaos: Android Automotive system image

Image: Android Automotive 14 (API 34 ext9) x86_64 emulator `system.img` (GPT, `super` with ext4 and erofs logical
partitions, apex, 280 apks), 5,859,442,688 bytes, downloaded from Google's SDK system-image repository
(`dl.google.com/android/repository/sys-img/android-automotive/x86_64-34-ext9_r06.zip`, SHA-1 checked against the
repository XML). Nothing of it is committed. Extraction-only runs use `Extractor.scan` and write the tree; the full
scan is `firmbom scan` (analysis included).

## Results of the extraction-only run (before and after the changes)

|  | Round 5 | Before (this round, baseline) | After |
|---|---|---|---|
| Nodes | 124,265 | 124,265 | 124,265 (same paths, same hashes) |
| Limits hit | 1 (`config.pumpkin`) | 1 | 0 |
| Containers not extracted / errors / carve failures | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| Warnings on nodes | 4 ("avb-vbmeta container yielded no members") | 4 | 0 |
| Wall time (shared, loaded machine) | 2,255 s | 2,332 s | 2,529 s (run under cProfile, which costs about 8 %) |

## 1. `config.pumpkin` and the probe budget

`system/usr/srec/sv-SE/config.pumpkin` (21 MB speech-grammar model, mostly zeros) holds 36,775 hits of the LZMA-alone
magic `6d 00 00` and 31,726 of `6c 00 00`; with the zlib and jffs2 hits that is 69 k candidates, more than
`max_probes_per_file` (50,000). Every one of them is rejected by the first test of the `lzma` probe (a dictionary of
0 bytes is below 4 KiB, a size of 0 is not a stream), but each still spent one unit of the probe budget, and the carve
was cut short.

Fix: `Handler.carve_prefilter` (an optional attribute a handler may define; the base class is untouched, the engine reads
it with `getattr`): `engine.carve` asks it, with the 64 bytes at the candidate, before the hit becomes a candidate.
`lzma` defines it as its own header test (`LzmaAlone.header_ok`, also the first test of `probe`), so no stream a probe
would have accepted is lost. Test `test_zero_heavy_data_does_not_exhaust_the_probe_budget_and_a_real_lzma_stream_is_still_found`
(60,000 hits in front of a real stream, which is still found at its offset; fails before).

## 2. The `data` leaves and the untyped nodes

Round 5 listed 51,937 `data` leaves and 7,661 nodes with no format. Measured on the extracted tree (path, extension,
the first bytes of each file in the blob store):

| Class | Files | Bytes | Verdict |
|---|---|---|---|
| Android binary XML (`RES_XML_TYPE`, chunk size = file size, string pool next): the 40,310 `.xml` of the apks (res/layout, drawable, ...) | 40,310 | 51.5 MB | missing name: now `android-axml` |
| Android resource table (`resources.arsc`, `RES_TABLE_TYPE`) | 288 | 221.6 MB | missing name: now `android-arsc` |
| Java serialization streams (`AC ED 00 05`; libphonenumber metadata) | 5,300 | 12.0 MB | missing name: now `java-serialized` |
| DER, one SEQUENCE the size of the file (x.509 `.der`, PKCS#7 `.rsa` signatures) | 1,008 | 1.5 MB | missing name: now `asn1-der` |
| TrueType collections `NotoSansCJK-Regular.ttc` (`ttcf`); the font detector reads `ttcf`, but the leaf was never named `font` | 2 | 44.2 MB | bug (carved for nothing, invisible to the font detector): now `font` |
| Kotlin metadata (`.kotlin_module`, `.kotlin_builtins`: protobuf, no magic) | 1,765 | 3.1 MB | closed by design (no magic, no members) |
| Models and tables of the speech and text stacks: `.tflite` parts (`TERSE_*` encoder parts, not the `TFL3` layout), `.pumpkin`, `.fst`/`.far`/`.mfar`/`.syms` (OpenFst), `.hotworddata`, `.binarypb`/`.pb`, `.hyb` hyphenation, `.mmap`, ICU `icudt*.dat`, `.art`, `.bc` (LLVM bitcode), `tzdata`, `precompiled_sepolicy`, `.brotli_bsdiff`, mozc data | about 3,300 | 584 MB | closed by design: vendor model formats without a public layout, none holds a member (the carve found none beyond the zlib streams of `.prof`/`.pb` listed below) |
| ART profiles (`.prof`, `.profm`) and `.pb`/`.bundle` with a zlib stream inside | 40 | 0.4 MB | opened: the carve finds the zlib stream (kept as it was; format `None` on the parent) |
| Nodes with no format: directories (5,613), symlinks (1,918), empty files (90) | 7,621 | 0 | nothing to read |

No class was a bug in a reader. The 7,661 untyped nodes are the 5,613 directories, 1,918 symlinks and 90 empty files
(a node with no content has no format), and 40 files that carry a zlib stream and were carved.

Changes (`extract/identify.py`, `engine.py`): `leaf_format(head, size=None)` names the formats that state their own
size when the size is given (`android-axml`, `android-arsc`, `asn1-der`), plus `java-serialized` and the `ttcf` font.
A named leaf is no longer carved (carving 40 k binary XML files for nothing was 346 s of the baseline's 2,332 s).
Layouts: AOSP `frameworks/base/include/androidfw/ResourceTypes.h` (chunk header, `RES_XML_TYPE` 0x0003 with an 8-byte
header, `RES_TABLE_TYPE` 0x0002 with a 12-byte header, string pool 0x0001), OpenType specification (TTC header), Java
Object Serialization Specification (stream magic and version), ITU-T X.690 (DER length). Verified on all 40,310 + 288 +
5,300 + 1,008 + 2 files of this image (every file the rule names carries the length it states; same paths and same
content hashes in the tree), and on hostile variants in `tests/test_aaos6_engine.py` (wrong length, no string pool, no
size given, inner tag, trailing byte, `ttcf` with 0 fonts or version 9).

Effect on analysis (not measured here, to be seen in the coordinator's gate): a node with a named format is not offered
to the detectors that scan `None`/`data` leaves (signature scan, crypto constants). The android manifest reader selects
members by path and is not affected; the font detector now sees the two `.ttc`.

## 3. Full scan (`firmbom scan`, analysis included)

Run on the sources of commit `e3115d69` (all changes above except the PNG/JPEG carve), `-f json tree cyclonedx --timings`,
isolated handlers on, on the shared machine (other lanes scanning at the same time), no time limit: it finished,
6,961 s wall (116 min; round 4 stopped it unfinished at 90 min). Exit code 4 (incomplete), reasons below.

| Result | Value |
|---|---|
| Nodes / files / containers extracted | 124,265 / 116,734 / 782 |
| Containers not extracted, errors, limits hit, carve failures, packed executables | 0, 0, 0, 0, 0 |
| Platforms | android, linux (operating-system components: android, linux_kernel) |
| Executables identified | 2,108 of 2,151 (97.7 % of the executable bytes); 1,906 confirmed, 200 likely |
| Not identified (45, "leads") | 23 `.so` (libvulkan_enc, libGoldfishProfiler, libblas, libstd.dylib, ...), 17 ART `.odex` of the apex java libraries (`javalib.odex`), 3 `.ko`, the Widevine HAL service, 1 `.dex`: no component owns them |
| Components | 1,074 (446 open source, 2 proprietary, 626 unknown origin) plus 76 leads listed separately; 491 applications, 301 libraries, 267 cryptographic assets, 42 firmware (apex modules), 34 frameworks |
| Warnings | none on nodes; `completeness.complete` is false for two reasons: 19,571,588 bytes of `data` leaves that look compressed or encrypted (the speech and text models above: closed by design) and 6 partial images (below) |
| Secrets audit | Google API key patterns in `libmonochrome_64.so` (WebView) and others, listed in `scan.json` |

The 6 partial images are `framework-res.apk/assets/geoid_height_map/tile-{1,3,5,7,9,b}.pb` (11-15 KB each, 73,479
bytes): a protobuf holding a JPEG and then a PNG. The carve found the zlib stream of the PNG and not the pictures, so 91-95 %
of each file was "unexplained". This was a missing format: PNG and JPEG are now carved from blobs (below), which
explains them. Extraction-only run on the final sources (2,720 s on the loaded machine): 124,265 nodes, 0 limits, 0 errors,
0 carve failures, no warnings; the only difference from the run before the carve is that the 12 zlib carves of the six
tiles became 12 `image` leaves (JPEG + PNG per tile); every other path, format and hash is the same. The full scan was
not repeated (two hours); the six tiles are expected to leave the partial list, which was not measured in `scan.json`.

Where the 6,961 s go (`scan.json` timings and 15-minute stack dumps with `faulthandler`):

| Stage | Seconds |
|---|---|
| Extraction | 2,229 |
| Detectors, total 2,197 | `signature_scan` (YARA rules over every binary and data leaf) 1,525; `code_match` 156; `fingerprints` 103; `microcode` 61; `build_paths` 52; `crypto_material` 43; `android_meta` 40; `kernel_config` 38; all the others under 30 each |
| Compose, known-file lookups, the audit overviews (secrets: one open and read per distinct file, 76 k files), output | about 2,500; the overviews alone were seen running for 20 minutes on 100 file operations a second |

The analysis stages are bound by file opens (a fresh open of a blob per detector and per file: `ScanView.read` opens the
file each time) and by YARA, not by anything extraction can change. That is outside this lane (`analyze/`, `audit/`);
suggestion for the coordinator: one pass that reads each distinct leaf once (a bounded head and a bounded
content window) and hands it to the detectors, and no YARA pass over leaves that `leaf_format` already names (the named
`android-axml`/`android-arsc`/`asn1-der`/`java-serialized` leaves are skipped by it now: 40 k + 5 k small files).

## Images inside blobs (PNG, JPEG)

`handlers/aaos6_images.py`: `png-in-blob` and `jpeg-in-blob`, carve only (they never match at offset 0, so a `.png` file
keeps its name `image` and is not opened as a container; `extract` is not called by the engine, a carved image is an
ordinary leaf of its parent, fmt `image`). PNG: signature, IHDR with legal fields, every chunk CRC, IEND; JPEG: SOI,
segments by length, a frame header with a legal precision and size before the first scan, entropy data to the next
real marker, EOI. Layouts: ISO/IEC 15948 (PNG), ITU-T T.81 (JPEG). Test on the real tile (JPEG 11,617 bytes at 6, PNG
618 bytes at 11,626, both byte-exact) and on hostile variants (bad CRC, cut, IEND with data, bad depth, no IHDR first, no
EOI, no scan, segment past the end, zero width, bad precision). The JPEG has a prefilter on its first marker for the
carve. Not verified on a second real sample (no other embedded images in this image; the JPEG parser is not checked
against a progressive or restart-marker file: written from the specification).

## 4. Where the time goes (extraction only, 2,332 s baseline, 124 k nodes)

From a per-node timer (`Extractor._process`, wall time) and a cProfile of the main process (the isolated worker is
one process, seen from the main process as a wait):

| Item | Time | Note |
|---|---|---|
| waiting for the isolated handler process (container extraction: 780 jobs) | 1,281 s of 2,480 | zip/apk 450-550 s (280 apks), the GPT/super/ext4/erofs/avb-footer copies 650-700 s, chromium paks 120 s (83 small files, one worker start each 200 jobs), jars 30 s |
| `open()` of 266,719 files | 616 s | 2.3 ms each on this machine (virus scanner on D:); 2.3 opens per node |
| reads | 263 s | 254 s is the SHA-256 of the 5.9 GB input, read once |
| `bytes.find` of the carve | 84 s | one find per carvable magic per carved file (2 M calls) |
| magic comparison per leaf (`_identify_at`) | 76 s own, 142 s with probes | 116,644 leaves, hundreds of magics each |
| import of `cryptography` through the UBIFS probe | 57 s once | a file that merely begins with the UBIFS magic |

Per-category node time before the change: apk 450 s, `.xml` leaf 346 s (40,310 files, 8.6 ms each), `text` 224 s
(28,170 files, 8 ms each), GPT image copy 144 s, ext4 136 s, png 122 s (26,745 files, 4.6 ms each). A leaf costs
4 to 9 ms because of the opens; the content is small.

Generic changes that keep every member (same 124,265 paths and hashes):

1. Named leaves are not carved (about 45 k fewer carves; the carve of the `.xml` leaves was 346 of the 2,332 s).
2. One open per leaf (the head read and the identification use the same handle): 116 k opens fewer, about 270 s on
   this machine; the tail magics of a file that fits the head window no longer seek and read.
3. Magic lookup by (offset, length) in a dict instead of one comparison per magic (76 s of `_identify_at` own time).
4. UBIFS probe rejects a bare magic before importing `ubi_reader` (57 s once, and any scan of an image that has such
   a file).
5. Carve prefilter (item 1 above): fewer candidates, fewer probe units.

Not done, outside the lane scope (`extract/base.py`, `extract/pool.py`): (a) `BlobStore.put_stream` creates a temp
file, writes, and renames for every file, also for the 35 % that are duplicates (116,734 file nodes, 75,983 distinct
contents here): hashing small payloads in memory and skipping the write when the blob is already in `_verified` saves
about 40 k create-write-rename sequences; in the isolated worker the set would need to live for the worker's lifetime.
(b) the isolated worker is one process and the main thread waits for it (1,281 s): a second worker for independent
containers would overlap the leaf work with extraction, but needs a deterministic order for the node ids.
(c) the worker is restarted every 200 jobs; each start costs seconds on this machine.

## ChromeOS ROOT-A and empty vbmeta

- A volume (ext2/3/4, FAT, exFAT, NTFS) at offset 0 followed by a tail longer than rounding (a Chrome OS root partition:
  an ext2 file system, then its dm-verity hash tree) is opened in place and only the tail is carved, from the end of the
  volume. Before, the whole partition was carved from byte 0 and the probe budget was spent inside the file system.
  Test `test_ext2_with_a_hash_tree_tail_is_opened_in_place_and_the_tail_is_carved` (a 512 KiB ext2 built with
  e2fsprogs 1.47.0 plus 32 KiB of hash-tree-like data and a gzip stream; fails before). Not run on the real
  `ROOT-A` (the Chrome OS recovery image of round 5 was not downloaded again).
- A `vbmeta` image with no public key (algorithm NONE, or a hash-only vbmeta) lists no member; it was reported with
  "avb-vbmeta container yielded no members". It is now opened empty (`meta["opened_empty"]`, handler `and_avb.py`;
  the engine accepts the flag for any handler, as it accepts `empty_volume` for file systems). Test
  `test_vbmeta_without_a_key_is_opened_empty_not_reported_as_yielding_nothing`; the four such images of this image
  no longer warn.

## Tests

`tests/test_aaos6_engine.py` (9 tests); fixture `tests/fixtures/aaos6/ext2-512k.img.gz` (README beside it).
Regression set run (all pass): the Android, AVB, carve, salvage, identify, compression, uefi, ubifs, size and
architecture tests (247 + 25).
