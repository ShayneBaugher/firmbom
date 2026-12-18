# Round 13, lane u13/engine: trailing containers and delta payloads

## 1. A container behind an executable that states its own length (`salvage/trailing.py`)

Reproducer: `D:\firmbom-work\u11\dl\codec\sz\b.bin` (181,696 bytes): an ELF whose section header table ends at byte 142,312,
followed by a second ELF (39,384 bytes). Before: one `elf` node, the second program invisible. After: the same node plus a
carved member `b.bin/@0x22be8.elf` (offset 142,312, 39,384 bytes); the first node keeps `fmt` `elf`, stays a leaf
(`extracted` false, like an appended archive) and gets `meta["trailing_container"] = "elf"`.

* `trailing.extent(f, fmt, size)`: the length a leaf states for itself. ELF: the largest of the program header table, the
  section header table, every section (`sh_offset + sh_size`, not NULL/NOBITS) and every segment (`p_offset + p_filesz`);
  32/64 bit, both byte orders; refused when the tables are cut off, absurd (more than 4 MiB of headers) or past the end of
  the file. PE: the section raw data, the headers and the certificate table. Device tree blob: `totalsize` (header fields
  checked). DEX: `file_size` (header size and endian tag checked).
* `trailing.tail_match`: from the end of the executable, up to 4,095 bytes of zero padding are skipped; at the first other
  byte the engine must recognise something at exactly that offset: another ELF/PE/DTB/DEX whose own extent fits, or a
  handler match (`Engine._identify_open`) of a *carvable* handler whose length (when it states one) fits and is at least 64
  bytes. A tail that starts with noise, or with a magic whose handler rejects it, is left alone: the file is named as before.
* Engine hook (`Engine._process_node`, after the appended-archive hosts and before the blind-stream step): only for a leaf
  with no handler match at 0, whose `leaf_format` is in `trailing.EXTENTS`, and that is not a kernel ELF. `_carve_children`
  gained a `given=` argument (members already known: nothing is searched, the salvage steps are skipped); the member becomes
  a normal carved child (`@0x..`) and is processed in turn, so a third executable behind the second is found by the second.
  An ELF whose section header table ends at the end of the file is skipped without opening it (header bytes already read).
* Never changes a node's `fmt` to name a leaf (the executable keeps `elf`/`pe`/`dtb`/`dex`).

Verified on: `tests/test_eng13_trailing.py` (10): ELF+ELF, ELF+padding+tar, PE+tar, DTB+tar, noise tails, table at the end of
file, truncated and absurd headers. Byte identity: 67 existing files (every ELF/PE/DTB/DEX/payload in `tests/fixtures`, 40
Windows executables) were scanned with the round-12 tree and with this one (`scripts/hashtree.py`: sha256 over every node,
all fields): equal for all but `b.bin` (intended) and `tests/fixtures/and/acme_payload.bin` (the closed reason now also says
three siblings were hashed, see 2). A sweep of the 631 ELF/PE files in the bench corpora C, D, F, H, J, K, L found no tail
that the rule would carve (0 hits, 0 inconsistent headers), i.e. no false positive there. The closed-source bench (13 vendor
images) was not re-run: the images are not on this machine and the brief forbids the bench; the rule cannot fire on a leaf
whose headers end at its end, which is the shape of every ELF in a clean rootfs.

Not done: Mach-O (fat or thin), `ar`, WASM and COFF objects have no extent rule here; a closed format whose handler states
no length and has the whole file as its region is unchanged. "Other closed formats with trailing containers" is covered
only as far as the leaf formats above and the existing rule for handlers with a known length (`length < size - 4096` is
carved from byte 0).

## 2. payload.bin delta operations (`handlers/eng13_payloaddelta.py`, `eng13_bspatch.py`, `and_payload.py`)

A delta partition is patched onto the previous build's partition, which the payload does not carry. Now:

* `AndroidPayload.sibling_pattern` lists the plain files beside the *scanned input* (existing engine hook, input only, no
  links, bounded). For every partition whose operations are all REPLACE*/ZERO/DISCARD or SOURCE_COPY / SOURCE_BSDIFF /
  BROTLI_BSDIFF, files at least `old_partition_info.size` long are hashed (SHA-256 over exactly that many bytes, cached
  across partitions, at most 64 files, name match first) and one is the base only when the hash equals
  `old_partition_info.hash`. A file of the right size and wrong hash is not used.
* Operations: SOURCE_COPY copies the source blocks; SOURCE_BSDIFF / BROTLI_BSDIFF apply the blob as a bsdiff patch
  (`BSDIFF40`, `BSDF2` with bzip2 or Brotli streams; written from AOSP `external/bsdiff` `patch_reader.cc` / `bspatch.cc`, no
  code copied) to the concatenated source extents; a hole extent reads as zeros. Control entries are bounded
  (2^24) and the new size bounds the output; Brotli needs the optional `brotli` module (without it the patch fails and the
  partition stays closed with that reason). `src_sha256_hash` is checked and counted (`source_hashes_checked` /
  `_mismatch`); what decides is the existing check against `new_partition_info.hash` (and every data blob hash).
* Result metadata: `ota.partitions[].base_image` (the sibling's name), counts above. Not applied, still named closed with
  the base hash: PUFFDIFF, ZUCCHINI, LZ4DIFF_BSDIFF/PUFFDIFF, MOVE, BSDIFF, `ENDSLEY/BSDIFF43` patches; the reason now says
  which operations this reader applies, and, when files were beside the input, how many were hashed.

Verified how: `tests/fixtures/eng13/mkdelta.py` (in WSL, `python3 mkdelta.py OUT <update_engine scripts> <aosp-bsdiff>`)
builds a 16-block base image and an incremental payload with the AOSP `update_metadata_pb2` bindings: SOURCE_COPY (two
extents, one with a hole), SOURCE_BSDIFF with a `BSDIFF40` patch (two source extents), BROTLI_BSDIFF with a `BSDF2`/Brotli
patch, SOURCE_BSDIFF with a `BSDF2`/bzip2 patch, REPLACE, ZERO. The patches were made by AOSP `bsdiff` built from source
(`platform/external/bsdiff`, main), and the same script runs AOSP's own `bspatch` with the operations' extents over the base:
its output equals the new image for every bsdiff operation. firmbom's output for the payload (base beside it) has the same
SHA-256 as that new image, and every `src_sha256_hash` matches. The AOSP `update_payload` checker (`paycheck.py`) could not be
used as a second reader: the copy in `system/update_engine/scripts` still expects the removed `old_kernel_info` field and
has no applier. Real incremental OTA packages were not tried (none downloaded: they are hundreds of MB and the base image
must also be had). `tests/test_eng13_payload.py` (11): base found by hash under another name, no base, wrong-hash base,
damaged blob, payload inside a zip (no siblings), bspatch units (SWAR byte add vs naive, hand-built patch with diff, extra and
seek, bytes outside the old file, truncated/forged headers, a flood of empty control entries).

Needs outside this lane: a `--base` option (CLI/`Limits`) so a payload inside an OTA zip, or in a directory scan, can be given
its base; today only a payload scanned as the input file itself looks beside itself. PUFFDIFF needs a puffin
(deflate "puff" stream reader and Huffman re-encoder) implementation and an independent reference; not started.
