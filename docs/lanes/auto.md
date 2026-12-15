# Lane notes: automotive flash (branch `unpack/auto`)

For the coordinator to fold into `docs/FORMATS.md`. Fixtures: `tests/fixtures/auto/` (README inside).

## VBF (`handlers/vbf.py`)

Layout sources (no vendor specification is public): the mk4 wiki VBF page <https://mk4-wiki.denkdose.de/artikel/vbf/start>,
the `vbf-tool` writer <https://github.com/EWYan/vbf-tool> (its generator computes `file_checksum`), `vbftool`
(PyPI 1.0a0: version values 2.2 - 3.0 and a letter-prefixed one, key names), `vbfdecode`
<https://github.com/consp/vbfdecode>. Downloaded to `D:\firmbom-work\ux\dl\auto\`.

| Case | Now |
|---|---|
| `data_format_identifier` low nibble != 0 (ISO 14229: encryption method) | named closed: one `block_<addr>.encrypted` "other" entry per block, `vbf_header.txt`, warning; nothing emitted as code |
| high nibble != 0 (compression method) | named closed the same way (`.compressed`), reason "no public description of the method"; block CRC-16 still checked (it covers the stored bytes) |
| unreadable identifier | closed (`unreadable-format`) |
| zero-length block (followed by the CRC of nothing, 0xFFFF) | skipped; real blocks after it are read. Zero bytes / 0xFF padding after the last block are not blocks |
| keywords in any capitals (`VBF_VERSION`, `HEADER`) and a letter-prefixed version | read |
| BOM, blank lines, `//` or `/* */` comments before the keyword | found at offset 0 (second handler `vbf-loose`, not carvable, same format `vbf`); wrapped files are still carved at the keyword |
| header with no data blocks | VBF node: `vbf_header.txt` (carries the `vbf_*` fields) + "other" `no_data_blocks` + warning |
| last block cut off, or an absurd length at the end | whole blocks kept; `vbf_incomplete_block` = "0xADDR: declares N bytes, M present" + warning (padding of 0x00/0xFF is not reported) |
| `file_checksum` | CRC-32 (zlib) over the binary part = all blocks including their CRC-16 trailers, not the text header (mk4 wiki + vbf-tool generator). `vbf_file_checksum` = `verified` / `verified (includes trailing bytes)` / `mismatch (header ..., computed ...)` / `absent` / `not checked (incomplete last block)` |
| block CRC-16 | `vbf_block_crc` = `verified` / `mismatch (n of m blocks)`; each mismatching block warns and is kept |

Why `vbf_block_crc` read `None` in the coordinator's probe: `ctx.meta` goes to `node.meta["format_info"]` of the VBF
node, and the script read `node.meta` of `nodes[0]`. The verdicts are in `format_info` and are also on every member file
(`vbf_block_crc`, `vbf_data_format`, ...), which is what the firmware component properties read.

Compression: **not decoded**. The only public statement is the header comment "0x00 = Uncompressed, 0x10 =
Compressed"; no public document or tool names the algorithm (searched: the projects above, several other community
tools, general search). I did not guess one. If an owner-supplied sample appears, a candidate decoder can only be accepted
when the decoded length equals a figure stored in the file; the file stores none (the CRC-16 and `file_checksum`
both cover the stored bytes), so a decoder could only be accepted against the header comments "Bytes:" total, which are
not guaranteed.

Needed outside this lane: `analyze/detectors/firmware_meta.py::_vbf` reads identity from member files; a closed VBF
therefore gets its identity from `vbf_header.txt`, which works today, but an owner may prefer the detector to read
`format_info`.

## Flash image joining (`extract/flashimage.py`)

`plan_images` / `emit_images`: segments sorted by address; a segment within 64 KiB of the group's end joins, gap filled
0xFF; the filler may not exceed max(4 KiB, 4 x data); a group never exceeds 256 MiB; overlapping ranges are listed
(`flash_overlaps` in format_info, a warning) and the later record wins. The image is built in a scratch file (VBF
blocks are copied in chunks, never held whole). Used by VBF, Intel HEX, S-record, TI-TXT, Tektronix hex and ODX-F.

Decision, per-block files vs image: a joined image *replaces* the per-block files (same bytes are never analysed
twice). A block with no neighbour stays `block_<addr>.bin`; VBF members keep `load_address`, `vbf_segments`
(`addr+length` list) and a per-image `vbf_block_crc`, so block boundaries are not lost. Text formats keep the
existing `seg_<start>.bin` names (existing tests). VBF/ODX-F multi-block images are `image_<start>-<end>.bin` (end exclusive).

ODX-F: BINARY flash data with a start address are joined by address the same way. `INTEL-HEX` / `MOTOROLA-S` flash data
stay one text file per FLASHDATA (each is joined by the hex/srec handler), so records are not joined *across*
FLASHDATA elements. `ENCRYPT-COMPRESS-METHOD` non-zero (ISO 14229 nibbles) is named (`<name>.encrypted|.compressed`),
not emitted as code.

## Tektronix hex (`handlers/auto_tekhex.py`)

Standard (`/`) and extended (`%`), checksums and lengths enforced. Verified on independent data: files written by
SRecord 1.64 `srec_cat -Tektronix` and `-Tektronix_Extended`, compared byte for byte with the input binaries (also the
Intel HEX and S-record written by the same tool, which exercises the joining). Note: the `srec_tektronix(5)` man page
example line carries a byte-sum data checksum, but the tool's real output and the Tektronix hex article use the sum of the
data nibbles; the handler follows the tool. Extended symbol records (type 3) are checked and counted, not decoded.
Intel HEX (types 0-5), S-record (S0 header text kept as `header`) and TI-TXT were already complete.

Not added (judged not worth a handler, no automotive tooling found using them): MOS Technology, Signetics, Atmel generic,
ASCII-space-hex, Verilog `$readmemh`.

## Other containers

| Format | Result |
|---|---|
| Caesar CBF (diagnostic descriptions) / CFF (flash files) | **named, closed** (`auto_caesar.py`): stub header `CBF-TRANSLATOR-VERSION:NN.NN` + byte 0x401 == 3. Only a community parser reverse engineered from a proprietary library exists (CaesarSuite, MIT, <https://github.com/jglim/CaesarSuite>); it labels fields "unknown/probably" and reads segments only when "embedded and unprotected". No sample available, so not opened. |
| FRF | **not recognised, documented only.** An FRF is an ODX/ZIP container encrypted with a fixed-key byte cipher whose key is vendor key material (the community tool ships it as a data file). No magic: encrypted bytes look random, so nothing can be named without the key. |
| SGO | no public layout found (only extension sites); no magic known. Not probed. |
| SMR-F | nothing public found at all. Not probed. |
| CBF | covered with CFF above (same stub header). |
| QNX ETFS | no public byte layout (QNX documents it as transactions in the NAND spare area, rebuilt at mount, no superblock) and no magic. Not probed. |

## Verification and tests

`tests/test_vbf.py`, `tests/test_vbf_cases.py` (every VBF case above, invented data), `tests/test_auto_flashimage.py`,
`tests/test_auto_tekhex.py`, `tests/test_auto_caesar.py`, `tests/test_odx.py`.
