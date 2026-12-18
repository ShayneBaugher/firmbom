# Round 10, lane u10/engine: arbitration and per-file cost

## 1. A volume that covers the whole file beats the partition table that also matches it

`Extractor._identify_open` (`extract/engine.py`): when the best match at offset 0 is a partition table (`PARTITION_TABLES`:
`mbr`, `gpt`) and another handler matched the same offset with a known length that ends within `WHOLE_TAIL` (512 KiB: GPT
backup header, alignment) of the end of the file, the covering match wins (highest priority among covering matches). The match
gets `info["whole"] = True` (the existing "claims the whole file" key, so the file is extracted in place and the tail is a
recorded gap) and `info["hybrid_table"] = "<mbr|gpt>"`, which `_extract_into` copies to `format_info.hybrid_table`.
Round 9's `handlers/real9r_isohybrid.py` (`iso9660-hybrid`) is deleted; its four tests (`tests/test_real9_isohybrid.py`) pass
unchanged on the engine rule, and `tests/test_eng10_arbitrate.py` adds: no hybrid handler registered, an MBR-only table, a
large appended partition keeps the table. The rule is general (a squashfs or any other volume with a known length that covers
the file), not ISO-specific. One difference from the handler: it set `ctx.consumed`, so the (up to 512 KiB) tail was offered to
the carver; now the tail is only a recorded gap.

## 2. Per-file cost of the salvage steps (5,000-member tar of small files)

Measured with a 1,000-member tar of 40 B - 8 KB members (`mk.py`: random, text, low-entropy; scan = extraction plus analysis on
the loaded shared machine): 72 s before, 51 s after; the scan tree hash (path, fmt, sha256, size, meta of every node) is
identical (`8d1292a7...`). Profile: nearly all of it was file system calls (create 17 ms, close 0.5-7 ms under the virus
scanner), not Python: each rejected transform attempt wrote a temporary copy (1,678 writes for 445 files).

* `salvage/steps.py::_validate_bytes`: for a file no longer than the 40 KiB sample the transformed image *is* the sample, so
  the probe runs on a `BytesIO`; the temporary copy is written only for the accepted attempt (`try_transforms`, `try_pair`).
  The same probes run in the same order, so budget charges and results are the same.
* `text_only`: a whole file up to 8 KiB made only of printable ASCII and line breaks is not searched by `try_transforms` or
  `try_streams` (a raw stream header carries zero bytes; a compressed or transformed body is not printable).
* `unmask.xor_candidates`: the first repetition check of a crib (`sample[p] ^ sample[0] ^ magic[0] != magic[p]`) before a key
  is built; equal results on 300 random samples and planted keys (`test_xor_candidates_equal_the_unshortcut_version`).
* `_tmp` / `streams.tmpfile`: the `tmp` directory is made when `mkstemp` fails, not checked before every file.
* Tried and dropped: a one-pass two-byte-prefix index in place of the per-magic `bytes.find` in `hits` (slower: 1.3 us per byte
  in Python against `find` at GB/s); `pyahocorasick` (unicode build, needs a 4-byte-per-byte str copy: 1.4 s against 2.3 s for
  238 `find` calls on 16 MB); a `re` alternation (11 s).

## 3. Noisy decode cap, and the damaged COW

* A file of at most 8 KiB (`SMALL_CLOSED`) whose stream search stops at `ATTEMPTS` decodes no longer adds a `limits_hit` entry of
  its own: one entry per scan, `<first path>: stream search stopped after 24 decodes (on N small file(s) of at most 8192
  bytes; this is the first)` (`_note_small_cap`). Larger files keep the per-file message.
* The damaged-COW cost: reproduced with the committed AOSP COW fixtures (`tests/fixtures/cod9/cow/*.xz`, 2.2 MB) with the first
  8 bytes zeroed: 17-24 s. Profile: not `carve` of the 2 MB file (0.3 s) but one header-less raw-LZMA candidate at offset 32/72
  that never errors and decodes to the 84 MB cap (9 s of decode and write), whose output `try_streams` then carves for an inner
  format (12 s in `bytes.find`: 238 distinct carvable magics over 84 MB). Now `decode_lzma(partial=True)` keeps the first
  `max(16 MiB, 10 x input)` bytes (`STAGE_FLOOR`, `STAGE_RATIO`); only when those hold a known format is the stream decoded to
  its end (`_decode_further`); otherwise it is recorded in `stream_attempts` as `decoded, unconfirmed` with `stopped_at`. The same
  scans take 5.2-5.6 s with the same node counts (77, 5). A stream with a format only beyond the stage, and no end marker, is no
  longer found (a compression ratio over 10 with the format after the first 16 MiB); a stream with an end marker is still
  limited the same way. The remaining 5 s is the 21 MB decode and carve.

## Verified how

`tests/test_eng10_arbitrate.py` (4), `tests/test_eng10_cost.py` (9), plus the existing salvage, eng3-5, eng8-9, carve, stream,
known-file, architecture and size-ratchet suites (385 passed, 2 skipped, 1 xfailed across 44 files).

## Not done / not verified

* The 5,000-member tar itself was profiled once (351 s under cProfile on the loaded machine) and measured at 1,000 members after
  the changes; the 5,000-member after-timing was not rerun.
* The rest of the generic carve cost is raw `bytes.find` bandwidth (238 passes over the buffer); no exact faster multi-pattern
  search was found in the installed dependencies.
