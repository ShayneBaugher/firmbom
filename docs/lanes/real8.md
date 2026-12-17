# Round 8, lane u8/real: images that did not finish, git packs, raw Cortex-M images

Method as in `real6.md` / `auto7.md`: extraction-only runs (`Extractor.scan`, tree written), one image at a time, with
`container_timeout_s` raised and `max_file_bytes` 16 GiB through `Limits` in a driver script (the u8/engine lane's
timeout work was not available, and `engine.py` / `base.py` were not touched).

## Added

### `extract/handlers/real8_gitpack.py`: `git-pack` and `git-pack-index`

Layout: git's `Documentation/gitformat-pack.txt` (https://git-scm.com/docs/gitformat-pack): `PACK`, version 2/3, object
count, objects (type/size varint header, zlib stream; OFS delta by back offset, REF delta by object id), SHA-1 trailer;
index v2 (fan-out, ids, CRC-32, offsets, large offsets, pack checksum, index checksum). The code is written from the
format description.

* Objects are inflated with an exact-size check; deltas are applied with source-size, copy-bounds and result-size checks,
  and a result is capped by the container's file limit and a 512 MiB held-bytes cap (a delta bomb is refused).
* The newest commit's tree (no other commit lists it as a parent, ties by committer time then id) is written as
  `worktree/<path>` with modes and symlinks; every other blob is `history/blobs/<id>`, commits and tags
  `history/commits/<id>.txt`, `history/tags/<id>.txt`. Submodule entries are `other`. Trees are not written.
* Checks recorded in `format_info`: `pack_checksum` (SHA-1 over the whole pack, `verified`/`mismatch`),
  `objects`/`objects_declared`, `unresolved_deltas`; a thin pack's REF delta whose base is missing is warned and skipped
  with its dependants, never guessed. A cut pack keeps the objects before the cut and warns.
* `*.idx` v2: the file length is derived from the offset table, the SHA-1 trailer is verified; it opens empty
  (`opened_empty`) with `objects` and `pack_sha1`; a failing checksum names the format and reports "unextracted".
* `carvable = False` for both (eight bytes of magic are not a signature inside a blob).

Verified on independent data: (1) `tests/fixtures/real8/sample.pack` (git 2.43.0 `gc --aggressive`, 3 commits, 3 delta
objects) and (2) a real public repository (`python-intelhex/intelhex`, bare clone, `git repack -a -d -f --depth=50`,
1,842 objects, 378 commits, delta chains up to 37): every one of the 56 files of `HEAD` has exactly git's blob id
(`git ls-tree -r HEAD`), trailer `verified`, no warnings; inner files (Intel HEX) open as usual. On that pack the scan
took 379 s on the loaded machine (the nodes are 1,205 and nearly all the time was disk).
Tests: `tests/test_real8_gitpack.py` (9 pass), plus `test_size_ratchet.py` and `test_architecture.py`.
Fuzz: `bench fuzz` rebuilds the corpus magic index (forbidden on the shared machine); instead 53,413 mutations (bit flips,
truncation, 0 / 0xFFFFFFFF / 0x7FFFFFFF words, inserted and appended bytes) of the two fixtures ran through probe and
extract with a 20 s deadline each: 0 exceptions other than `NotThisFormat` / `LimitExceeded`
(script: `D:\firmbom-work\u8\dl\real\tools\gitfuzz.py`).

## Raw Cortex-M `.bin`: designed, tested on real images, NOT committed (needs a decision outside this lane)

A strict vector-table probe works: initial SP word-aligned in 0x10000000-0x3FFFFFFF, words 7-10 zero, reset / NMI /
HardFault non-zero, at least one more of words 4-6 and 11-15 non-zero, all with bit 0 set, all in one 16 MiB window,
handler span below the file size, 256 B - 16 MiB. A first version required six vectors and missed all real Cortex-M0
images (they set only reset, NMI, HardFault and SysTick); with the four-vector rule all 7 STM32 `.bin` files of the
`candleLight_fw` v2.0 release (31-393 KB) matched and random / compressed / text / zero / 0xFF data did not (300 random
tables, no match; a random table passes with probability below 1e-7).

It was removed again because naming such a file through a handler marks the node `extracted` (a container with no
members), and `analyze/view.py::leaf_files()` drops extracted nodes, so every detector that scans raw `data` leaves
(signature scan, crypto algorithms, firmware meta, soc boot ...) would stop looking at the image. Keeping the label `data`
does not help. The change that is needed is an engine-level "named leaf" annotation (a node meta key set by a probe
without marking the node extracted), which touches `engine.py` (u8/engine's scope). The probe code and rules above are
what to put there. Raw Cortex-M `.bin` stays `data` for now.

## Images

| Image | Source | Size | Result |
|---|---|---|---|
| AGL IVI demo (Qt) raspberrypi4-64 .wic.zst, release walleye 22.91.0 (gl-ivi-demo-qt-raspberrypi4-64.wic.zst) | download.automotivelinux.org/AGL/release/walleye/22.91.0/raspberrypi4 | 1.22 GB (zst), 7.69 GB image | NOT finished, stopped by me after about 2 h 15 min. The zstd stage and the partition table worked (136 MB FAT boot partition and the ext4 root stored as blobs within the first hour). The ext4 extraction then wrote files at 30 files/s for 20 minutes, 3-5 files/s for the next hour and about 1 file/s at the end (the shared D: disk at 40 MB/s total, 45 ms per read, every file scanned by Defender): 18,042 of about 92,700 in-use inodes (the figure from round 6) after 2 h 15 min, main process 9 s of CPU in that time. At that rate the root needs 20 hours, so I stopped. No 	ree.jsonl is written until the scan ends, so nothing was classified. Same finding as round 6: the limit that bites is time on a slow shared disk, not a format |
| AGL flutter raspberrypi5 .wic.xz (8.31 GiB image) | download.automotivelinux.org | not downloaded | Not attempted: it has the same ext4 layout (110 k inodes) and would not finish on this disk either. With max_file_bytes at its current default (16 GiB in this tree) the xz size refusal and the 600 s carve of round 7 no longer occur; the engine lane's carve-skip item is still needed for images over the limit |

## Not done

* Dell UEFI capsule (Latitude 5350, vendor GUID `88CF10BD-...`, chunked zlib): the sample comes from fwupd.org (LVFS),
  which now answers automated requests with a bot-detection challenge page. I did not work around it, so there was no
  sample to examine and no layout was cited or guessed. The round 6 findings stand.
