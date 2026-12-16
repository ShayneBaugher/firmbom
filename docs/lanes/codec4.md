# Lane notes: codec, round 4 (delta formats and the remaining codecs)

Branch `u4/codec`. Scope: `src/firmbom/extract/codecs/*`, `handlers/cod4_*`, `cod3_*`, `cod_*`, `arc_*`, `tests/test_cod4_*`,
`tests/fixtures/cod4/*`. Fixture recipes: `tests/fixtures/cod4/README.md`. Reference tools and downloads are under
`D:\firmbom-work\u4\dl\codec` (never in the repository).

## What was added

| Format | Result | Verified how |
|---|---|---|
| bsdiff `BSDIFF40` and `ENDSLEY/BSDIFF43` (`codecs/bsdiff.py`, `arc_delta.py`) | decoded and checked (three bzip2 blocks, triples sum to the new size, diff and extra sizes match); a patch that reads no byte of a base (empty base) is **opened** to the new file; any other patch is named with its base requirement and its extra block (the bytes the base lacks) is stored as `extra.bin`. `bsdiff.apply(patch, old)` rebuilds the file when a base is available (for a future sibling or payload hook) | patches written by Debian `bsdiff` 4.3-23 and by Endsley's bsdiff (built from GitHub); both tools' `bspatch` rebuild `new.bin`, and `bsdiff.apply` equals it; Endsley's tool wrote the empty-base patch that opens whole |
| imgdiff `IMGDIFF2` (`cod4_imgdiff.py`) | named: chunk table walked (normal, deflate, raw), each patch offset must point at a `BSDIFF40` header; reports chunk counts, literal bytes and the base size the old image must have | **not verified on a real sample**: no tool here writes the format, tests use a table built from the AOSP layout with a real bsdiff patch per chunk |
| LZNT1, plain Xpress, Xpress-Huffman block (`codecs/msxca.py`) | decoders (no handler: they are streams inside NTFS, WIM, prefetch) | LZNT1 written by the `lznt1` 0.2 package, read equal by libfwnt and dissect.util; Xpress-Huffman block written by wimlib 1.14.4, decoded to the exact original; plain Xpress written by the test encoder (MS-XCA 2.3), read equal by dissect.util (libfwnt 20260602 diverges at the first 16-bit-length match, so it does not count) |
| PKWARE DCL implode (`codecs/dcl.py`, zip method 10 in `cod_zipmethods`) | decoder; `cod_zipmethods.member` opens method-10 members (size and CRC-32 checked) | streams from StormLib's pklib (4 inputs, dictionaries 1024/2048/4096) decode to the exact input and are accepted by zlib's `blast`; ASCII-literal mode through the test encoder, whose output `blast` decodes to the exact input in both modes |
| Android COW / VABC snapshot (`cod4_cow.py`) | named: v1/v2/v3 header checked, v3 operation table counted per type, compression algorithm and block size reported; not unpacked (copy and xor operations need the base image) | **not verified on a real sample**: layout from AOSP `cow_format.h`, tests use files built from it |

Fuzz: `python -m bench fuzz` could not be used. For a handler without `fuzz_seeds` it first rebuilds the seed index with a
scan of the 75 tuning images (2.8 GB, 15+ minutes on the loaded shared machine), which the lane rules forbid. Instead
`bench.fuzz.mutate` fed 150 mutated inputs per handler (`cow`, `imgdiff`, `bsdiff40`, `bsdiff43`; seeds: the committed
patches and synthetic v2/v3 COW and IMGDIFF2 files) through the full `Extractor.scan`: no exception escaped, no crash
file written (the script is not committed; the msxca and dcl codecs have no handler, their tests feed random and cut
input and accept only `CodecError`).

## Closed, and why

* **Xpress-Huffman streams of more than one 64 KiB block**: the codec refuses them. wimlib's chunks, joined end to end,
  decode in libfwnt for only 3 of 90 cases because the padding that ends a block varies, so the start of the second
  block's table cannot be derived from the decoder state; no Microsoft-written multi-block stream (a Windows 10
  prefetch `MAM` file) was available to learn the rule from. A guess could return wrong bytes, so none is offered. The
  Prefetch (`MAM\x04`) container is therefore not a handler.
* **zip PPMd (method 98, PPMd var. I)**: not started. The reference (7-Zip's `Ppmd8.c`, public domain) is 1,574 lines with
  three restore methods (restart, cut-off, freeze) and its own allocator; WinZip writes the cut-off method, so a
  restart-only port would open few real files. The probe in `archives.py` does not accept method 98 members either.
  Reference for a later attempt: `7z a -tzip -mm=PPMd`.
* **ZPAQ**: stays named (`arc_named.py`). A decoder needs the ZPAQL virtual machine and all nine model components, and
  modern archives are journaled (index blocks, deduplicated fragments), so unpacking a block does not give files. The
  `zpaq` tool and `pyzpaq`/`zpaq` wheels exist as references.
* **lzham**: no signature (a raw LZHAM stream has none); `pylzham` 0.1.3 is a reference, but a decoder is a project of its
  own. Not started.
* **aPLib, LZS (QIC-154), Quantum**: no reference compressor or tool was found (no Debian package, no PyPI package with an
  encoder), so a decoder could be checked only against my own encoder; per the rule, none written. They are also streams
  inside other containers, with no file signature.
* **UCL NRV2B/D/E**: already decoded in `extract/upxlib.py` and `extract/ucl.py` (UPX and QNX images).
* **Courgette**: the format was removed from Chromium (the source tree no longer holds it), so no layout is available;
  not named.
* **imgdiff normal/deflate chunks, bsdiff with a base**: need the old image. `bsdiff.apply` is ready for it.

## Outside this lane (needs a change elsewhere)

* `handlers/archives.py` line 75 lists the zip methods the probe accepts: add `10` (DCL) so that a zip whose members use
  it is opened through the engine (the decoder is wired in `cod_zipmethods`; `tests/test_cod4_dcl.py` checks it directly).
* A sibling or payload hook (u4/engine, `and_payload.py` `SOURCE_BSDIFF`) can call `codecs.bsdiff.parse` and `apply` to
  patch with a base; nothing in this lane has a base to apply to.
* `wim.py` and `ntfs.py` carry their own LZNT1 and Xpress-Huffman decoders; they could call `codecs.msxca` (not changed:
  other lanes' files).
