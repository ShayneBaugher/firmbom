# Round 8, lane u8/engine: big-image robustness

## 1. The container allowance counts work, scales with size, and has a ceiling

`Limits.container_timeout_s` (1,800 s) used to be wall-clock: on a slow or busy disk a 3.9 GB ext4 was cut off however
little the scan itself had done. Now (`extract/base.py`, `Limits.allowance`, `Budget._check_time`):

* **Work allowance** = `container_timeout_s` (still the base, and still what `--timeout` sets), grown to
  `source length / container_min_rate_bytes_s` (1 MiB/s: an 8 GiB source gets 8,192 s), at most `container_ceiling_s`
  (21,600 s). A base above the ceiling is honoured.
* **Work used** = CPU seconds of the extracting process since the container began (`time.process_time()`, so time spent
  waiting for other programs is not counted) plus the I/O the process did at a nominal `container_io_rate_bytes_s`
  (64 MiB/s; bytes read and written from `psutil` I/O counters when present, otherwise the bytes the container wrote).
  Measured at most every 0.25 s.
* **Wall ceiling** = three times the work allowance, never more than `container_ceiling_s`. It is the hard stop for a
  hung or starved extraction and it sizes the isolated worker's reply timeout (+30 s).
* The warning says which one stopped it: `container extraction used its work allowance of N s (CPU and I/O time it used:
  T s; allowance = container_timeout_s ..., grown to ... KiB/s of source up to ... s)` (budget `container_timeout_s`),
  or `container extraction stopped by the wall-clock ceiling (...)` (budget `container_wall_s`); a worker that never
  answers is reported with the wall figure.
* External tools (unblob, binwalk) get the scaled wall time. Speculative stream decodes in `salvage/steps.py` keep the base
  wall clock (they are bounded by decode counts and caps).

Deterministic output is unaffected: the allowance only decides whether a limit is hit, as before.

## 2. A known whole-file stream that a limit stopped is not carved

When a stream decompressor is refused by a size limit (an 8.3 GiB `.wic.xz` at `max_file_bytes`), the engine used to carve the
whole compressed file for up to 600 s (chance magics inside compressed bytes). `salvage/known.py` reads the framing without
decoding: xz (footer, index CRC and flags checked, walked backwards over stream padding and concatenated streams; gives the
uncompressed size) and zstd (frame and block headers walked forwards, skippable frames stepped over; gives the declared
content size). If the file is exactly such a stream, the node is recorded as not extracted with the reason
`xz stream of N bytes (S stream(s), decodes to U bytes) not decoded: <the limit that stopped it>` and
`meta["whole_stream"]`; carving is skipped. A stream with anything after it, or with a damaged index, is carved as before.
gzip and bzip2 state no length, so they are unchanged.

## 3. Small stored files are identified without reopening them

`BlobStore.put_stream` keeps the bytes of a payload that fits one chunk when it is at most 16 KiB (`SMALL_PAYLOAD`);
`ExtractContext.add_file` collects them (`ctx.small`, at most 16 MiB per container); the isolated worker returns them (hex) and
the engine holds up to 128 MiB (oldest dropped first). `Engine._process` identifies such a node from a `BytesIO` of those
bytes (length and SHA-256 key checked) instead of opening the stored copy. Identification reads the same bytes, so the result is
identical (test `test_the_identification_from_memory_equals_the_one_from_disk`); 40 small members cost 0 blob opens instead of 40.

## 4. OCI/docker layers: optional merged view

`handlers/arc_oci.py` (`oci-image`, priority 56, node format stays `tar`): recognises a `docker save` archive
(`manifest.json` + `repositories` or layer members) and an OCI layout (`oci-layout` + `index.json`). The layers always open
as before. With `Limits(oci_merged_view=True)` (default off) the image's merged root file system is also listed under
`merged/<n>/`, following the image-spec change-set rules: layers in order, later files replace earlier ones, `.wh.<name>`
deletes `<name>` below, `.wh..wh..opq` empties a directory of lower content (a layer's own entries are applied after its
whiteouts), a file replacing a directory removes its subtree, hard links become copies of their target, symlinks stay links.
Layers may be plain, gzip, or zstd (when `zstandard` is installed); an unreadable layer gives a warning and no partial view.
Decoding is capped by the container output budget. `format_info.oci_merged` records tags, layer count, whiteouts, opaque dirs.
The view duplicates nodes (file bytes are stored once), which is why it is opt-in. Sources: OCI image-spec `layer.md`,
`layout.md`, `manifest.md`; moby docker-image-spec v1.2.

## Verified how

* `tests/test_eng8_limits.py` (14): allowance arithmetic; waiting does not spend the allowance; CPU does, with the message;
  wall ceiling; xz/zstd framing (multi-stream, padding, trailing junk, damaged index, cut zstd); a limit-stopped stream is not
  carved (and one with trailing data still is); small files not reopened (in process and isolated); identification equal with
  and without the memory path.
* `tests/test_eng8_oci.py` (6): docker save and OCI layout with whiteouts, opaque dir, hard link, symlink, gzip layers;
  default adds nothing and everything else is unchanged with the view on; unreadable layer; non-image tar; layer bomb.
* Real: a 2 GiB ext4 (`mkfs.ext4 -d`, WSL binsbom) compressed to a 378 KB `.xz`: `known_stream` reads 1 stream, 2,147,483,648
  bytes; with `max_file_bytes` 256 MiB the scan ends in 17.5 s with the reason above and one node (no carve).

## Not verified on a real sample

* The docker/OCI merged view was checked on synthetic images built with `tarfile` (spec rules), not on an image pulled from a
  registry; zstd layers need `zstandard` and were not exercised.
* The slow-disk scenario itself (3.9 GB webOS wic, AGL 7.5 GB wic) was not run: the real lane owns those images.

## Outside this lane's scope (needed edits)

* `extract/worker.py` (not in the scope list): two lines. The isolated worker's deadline used `container_timeout_s` and now
  uses `limits.wall_seconds(source_length)`; it returns `ctx.small`. Without them the allowance would not apply in isolated
  runs. The coordinator should accept them with this branch.
* No CLI switch for `oci_merged_view` (cli/scan.py is out of scope): enable it with `Limits(oci_merged_view=True)`.
