# Round 7, lane u7/speed: the cost of a big image

Measured on the closed-source bench inputs (MikroTik RouterOS 7.16.2 mipsbe npk, 10.6 MB; the Ubiquiti EdgeRouter X
root squashfs, 71.7 MB, 34,990 nodes) on a loaded shared machine. CPU is `time.process_time()` of the scanning
process (isolation off, so everything is in that process); wall time is not comparable between runs.
Scripts: `D:\firmbom-work\u7\dl\speed\scripts\{prof,ext,leafstats}.py`.

## What the profiles say

Extraction of the squashfs (cProfile, 452 s wall for 93 s CPU): 421 s of the wall are file-system calls on D: with a
virus scanner in front: `open` 2-3 ms each (69 k calls), `mkstemp` 5 ms and `os.replace` 3 ms for each of the 16,174
distinct blobs (`BlobStore.put_stream` was 190 s of it), `mkdir` 0.4 ms. CPU is small (squashfs/lzma 7 s).
Full scan of the MikroTik npk (cProfile, 378 s CPU): Capstone 270 s (`code_features.section_constants` 164 s for the
code-match detector, `weakness.absint` 111 s for the weakness overview, both disassemble every executable section
separately), YARA rule compilation 21 s (158 rule files compiled at every start), `strings` scans 33 s.
Opens are not significant on that input (18 k, 7 s); they dominate on a many-small-files image like the AAOS one.

## Changes

1. `BlobStore.put_stream` (extract/base.py): a payload that fits one chunk (every file under 1 MiB, i.e. nearly all) is
   hashed in memory; a blob this process already holds is not written again (no temp file, no rename); a new blob is
   created under its own name in one `O_EXCL` open (no `mkstemp`, no `os.replace`). A crash can leave a partial blob;
   that is safe because a blob found on disk is hashed by `_blob_ok` before it stands in for new content, and replaced
   when it differs (test `test_a_damaged_blob_found_on_disk_is_replaced`). The verified-set is now shared by every
   `BlobStore` on the same directory in one process: the isolated worker opens a store per job and used to re-hash an
   existing blob for each duplicate.
2. `ScanView.read` and `FsRoot.read` (analyze/view.py): files up to 256 KiB are read once and served from a bounded
   (96 MiB, oldest-first) per-tree cache keyed by SHA-256; the audit overviews, detectors and the config/secret
   readers all go through these calls. Contents are identified by their hash, so what a caller gets does not depend
   on cache state; larger files are read as before.

## Equality

Same inputs, same `scan.json`, `sbom.cdx.json`, `tree.jsonl` (SHA-256 of each file equal, base = the commit before
this lane, `SOURCE_DATE_EPOCH` fixed) for the MikroTik npk; same tree jsonl for the squashfs (every node, hash, meta).
See the lane report for the numbers.

## Checked, not changed

* YARA over named leaves: `signature_scan._wanted` already skips files under 4 KiB, the resource tables (by path),
  fonts and media. In the AAOS tree (final.jsonl of round 6) the named leaves above 4 KiB are 1,203 `android-axml`
  (13.9 MB), 154 `java-serialized` (8.9 MB), 0 `asn1-der`; 288 `android-arsc` and 234 `font` are skipped already. A
  new skip would save at most those 1,357 files (23 MB) and could not be proven lossless without the image (deleted),
  so it was left.
* Detectors keyed on `fmt in (None, "data")` (build_paths, rust_crates, crypto_algorithms, web_assets) also require
  `node.root is None` (a top-level input, not a member of a file system) for the `None`/`data` case, so the named
  leaves (all members of file systems or archives) were never offered to them. `kernel_config`/`kernel_exports`/
  `device_tree`/`firmware_meta` look for kernels, DTBs and boot loaders, none of which these leaf formats are.
  Loss: none by construction; not verified on the image.

## Not done (outside scope or needs a decision)

* `extract/engine.py` `_process` opens each stored file again for identification (21.7 k opens, 22 s CPU, ~3 ms wall
  each here) and `_identify_open` re-reads what `put_stream` just held in memory: handing the head of a small payload
  from `add_file` to the engine would remove that open (engine is out of scope).
* Capstone: the code-match detector and the weakness overview disassemble the same sections twice; one shared decode
  would remove roughly 40 % of the CPU of a scan of binaries (needs a design decision, analyze/ is in scope but the
  change is large).
* YARA rule compilation (21 s per scan start): a compiled-rule cache (`Rules.save`) keyed by rule-file hash.
