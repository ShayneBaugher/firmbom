# Lane notes: engine3 (magicless formats, typed-data gaps, archives behind long headers)

Branch `u3/engine`. Scope: `engine.py`, `unmask.py`, `salvage/*`, `handlers/eng3_*`, `tests/test_eng3_*`, `tests/test_salvage_*`,
`tests/fixtures/eng3/*`, `docs/lanes/engine3.md`. Input: the gap table of `harden.md`.

## 1. The blind-decode hook (formats with no magic)

`salvage/blind.py` plus one call in `Engine._process`. A handler opts in with `blind = True` (read with `getattr`, like
`zero_probe` and `appended`) and may set `blind_size` (smallest, largest input), `blind_entropy` (least entropy of the first 64 KiB)
and `blind_suffixes` (a file name ending that lets it try a file inside an extracted file system). The hook runs only for a file
that nothing identified at offset 0 (no magic, no leaf format, not carved from another file, at least 32 bytes), of firmware level
or with a suffix hint, whose head is not one repeated byte. Each opted-in handler gets one `probe` (charged to the file's probe
budget), strongest first. The probe must accept only on an exact length, a checksum, a size prefix, or a parse that cannot be noise;
the hook itself accepts nothing.

| format | handler | accepted when |
|---|---|---|
| Brotli (RFC 7932) | `brotli-raw` | the stream is complete exactly at the end of the input (or before a run of 0x00/0xFF padding); output counted and dropped in the probe, bounded by max(64 MiB, 50 x input) and 30 s |
| LZ4 block | `lz4-block` | size prefix (LE or BE) equals the decoded length; or CRC-32 / Adler-32 of the output in the last four bytes (LE or BE); or the bare block parses to the last byte with at least four matches and expands |

Opened examples: `sample.tar.br.bin` (brotli CLI 1.1.0, quality 9) and `sample.tar.lz4block` (the block cut out of an `lz4 -9` frame,
lz4 CLI 1.9.4), each to the tar and its members. V7 tar and `cpio -H tar` were already identified at offset 0 (`zero_probe`);
`cpio -H tar` output from GNU cpio 2.15 opens. Raw deflate / zlib without header / raw LZMA are the existing `salvage/streams.py`
steps (not changed). Not done: raw LZF/FastLZ/LZSS (no format check of their own: a size prefix cannot confirm them), brotli with
data after the stream (the decoder reports no stream end position).

Cost, measured on the 13 closed-source bench inputs (extraction only, same process, hook off then on, `D:\firmbom-work\u3\dl\engine\cb_time.py`):
the hook ran 3,250 times, accepted nothing, and cost 2.4 s in total against about 1,000 s of extraction (0.25 %, budget +3 %). Node
counts are identical with it off and on for all 13 inputs. Wall times of the runs differ by more than the hook costs because the
machine was shared; use the hook time.

Needs a decision outside this lane: `Handler` in `extract/base.py` could declare `blind`, `blind_size`, `blind_entropy`,
`blind_suffixes` (default False) like `zero_probe`.

## 2. Formats that were typed `data` (unblob sample set, MIT)

Every handler below was checked against the unblob project's own test inputs and outputs (fixtures in `tests/fixtures/eng3/unblob`, README
there): the sha256 of each file unblob extracted must be among the blobs firmbom stores.

| format | state | handler / notes |
|---|---|---|
| TRX v1/v2 (netgear/openwrt) | opened | `trx-crc` (`eng3_vendor.py`, priority above `boot.py`'s `trx`): that handler compares zlib's CRC-32, OpenWrt's `trx` stores the inverted one, so real TRX images were `data`; both conventions accepted, the one that matched is in metadata |
| Xiaomi HDR1 / HDR2 | opened | `xiaomi-hdr`: header CRC-32 (inverted), blob headers, signature kept as `signature.bin` |
| HP BDL, HP IPKG | opened | `hp-bdl`, `hp-ipkg` (IPKG entries carry a CRC-32 that is checked per file) |
| Instar HD | opened | `instar-hd`: the three changed zip signatures are restored at the places the central directory names (not a blanket replace); written as `instar_hd.deobfuscated`, which the engine then opens as zip |
| QCA LZMA | opened | `qca-lzma`: accepted only when the raw LZMA stream decodes to exactly the stated size |
| uzip (FreeBSD, zlib / xz / zstd) | opened | `uzip`: block table, holes are zero blocks, trailing hole blocks are not written (count in metadata); unblob writes only the stored blocks one after another, which are exactly the stored blocks of firmbom's disk image (tested) |
| LZFSE streams (`bvx-`, `bvxn`, `bvx1`, `bvx2`) | opened | `lzfse-stream`: block walk to `bvx$`, output length must equal the summed block sizes. Defect in `handlers/_lzfse.py` (outside this lane): it reads a `bvx1` payload at +770, the block header is 772 bytes; worked around by removing the two pad bytes from the copy it decodes (remove when `_lzfse.py` is fixed) |
| QNX deflate (`iwlyfmbp`, LZO1X and UCL NRV2B) | opened | `qnx-deflate`; LZO1X decoder written here from the kernel's `Documentation/staging/lzo.rst`, every block must decode to its stated size |
| PAR2 | named, no content | `par2`: every packet checked by its MD5; `files.txt` lists the protected files (name, size, MD5), metadata keeps block size, recovery slices, creator; the protected files are not in a recovery set |
| NuttX CROMFS (LE and BE) | opened | `cromfs` (`eng3_cromfs.py`), LZF blocks via `codecs/lzf.py`; hard links and directory links; structure is the only check (no checksum in the format) |
| QNAP firmware (`icpnas` footer) | named, closed | `qnap-encrypted`: stream cipher keyed from footer fields; no specification (community reverse engineering only) and a pure-Python decoder would cost minutes per MB |
| Alpha Networks / D-Link WRGG03 | named, closed | `alpha-wrgg03`: plain 160-byte header, AES payload under a vendor-tool key. Alpha v1 (whole image encrypted, identified only by ciphertext prefixes of known models) is not named |
| Autel ECC | named, closed | `autel-ecc`: fixed vendor key table, no specification |
| zstd with prefix / suffix, lzip | already open | the unblob samples (`lorem.prefixed.zstd`, `.suffixed`, `.both`, `lorem.txt.lz`) open on this base |
| ARC (`.arc`) | not done | belongs to the codec lane (RLE/LZW/squeeze variants) |
| zstd truncated, cut downs | not done | stay `data` (truncated frames have no end to verify) |

Fixtures that are not in the unblob set: `sample.tar`, `.br.bin`, `.lz4block` (README in `tests/fixtures/eng3`). Tests do not need WSL.

## 3. An archive behind a long header, found from its end record

`salvage/endrecord.py` (called from `_carve_children` with the other salvage steps) reads the end of the blob. A ZIP end record
(with the zip64 locator and record when its 32-bit fields are 0xFFFFFFFF) names where the central directory lies relative to the
archive start, so the start is the directory position minus that offset. Accepted only when: the record ends the file (or only
0x00/0xFF padding follows), for zip64 the locator and the record give the same start, the directory parses entry by entry to
exactly its stated size, and the first local headers sit where it says. The result is a `zip` match of known length that replaces
the per-member `PK 03 04` matches carving found. `colors_garbage.zip` (1024 vendor-looking bytes then a zip64 archive) was two cut
zips (91 and 366 bytes, one with a warning); it is now one 457-byte zip with the same two members unblob extracts, no warnings.
The same step ran for headers of 64 to 9000 bytes and a stray `PK 03 04` inside the header (tests).

`salvage/zeroprobe.py` does the same for the handlers with `zero_probe` (the v7 tar): the probe's own checksum is offered the offsets
a header can end on (every 16 bytes to 4 KiB, every 512 to 64 KiB) inside regions nothing explained. A v7 tar behind a header of 512
to 8192 bytes opens; noise, text and 70 KB of random bytes do not.

Other end-record archives (xz index, lzip trailer, UDIF koly) already have long magics that carving finds, so they were not added.

## Verification

- Tests (all pass, no WSL): `test_eng3_blind.py` 11, `test_eng3_vendor.py` 17, `test_eng3_comp.py` 18, `test_eng3_cromfs.py` 4,
  `test_eng3_named.py` 7, `test_eng3_endrecord.py` 18 (75); with the existing `test_salvage_*` (96 incl. size and architecture ratchets) green.
- Reference tools: brotli CLI 1.1.0, lz4 CLI 1.9.4, GNU tar 1.35, GNU cpio 2.15 (Debian in WSL `binsbom`); unblob 26.11.26 outputs.
- Fuzz: `python -m bench.fuzzall <16 handlers> --seconds 40 --seed 1` seeded from the fixtures (`D:\firmbom-work\u3\dl\engine\fuzz`). Two findings:
  a `brotli-raw` "hang" (replays in 0.03 s in a fresh process: machine load) and an `lz4-block` "partial" (a mutated block that still
  parses to its end is accepted: the format has no checksum, only the stricter framings carry one; inherent). Executions per handler:
  213 (lz4, pure Python) to 18,067 (par2). No crash, memory or budget finding.
- Hostile cases in the tests: bit flips, truncation at several lengths, absurd table entries, inconsistent end records, locator and record
  naming different starts, bombs (150 MiB brotli, output limits), noise (hundreds of random blobs per handler).

## Needs outside this lane

- `handlers/boot.py` `Trx`: unify with `trx-crc` (inverted CRC) and drop one of them; mine wins by priority.
- `handlers/_lzfse.py`: `bvx1` header size 772, not 770.
- `handlers/archives.py` `Zip.measure`: a zip64 archive that starts after offset 0 is never measured (32-bit offsets 0xFFFFFFFF are skipped);
  `endrecord.py` covers the behind-a-header case only.
- `extract/base.py`: declare `blind`, `blind_size`, `blind_entropy`, `blind_suffixes` on `Handler`.
- `docs/FORMATS.md`: fold the table of section 2.

## Not verified on a real sample

No real firmware image of any of these formats was available: every check above is on the unblob test inputs (small generated files) or
on files built here with the reference tools. Brotli and LZ4 inside real flash images, the QNX deflate of a real IFS and the WRGG03 images of
shipped devices are untested.
