# Lane notes: automotive round 2 (branch `u2/auto`)

Extends [auto.md](auto.md) (VBF, ODX-F, flash joining, Tektronix hex, Caesar named). Fixtures: `tests/fixtures/auto2/`
(README inside, every file with the tool or URL it came from). Nothing here names a vehicle maker.

## Census

| Format | Used by | Public layout? | Status now |
|---|---|---|---|
| Intel HEX `.hex .ihx .a43` | every MCU tool chain | yes (Intel 1988, SRecord man pages) | **opened** tolerantly (`auto2_hex`) |
| Motorola S-record `.s19 .s28 .s37 .mot .srec` | MCU, ECU flash | yes | **opened** tolerantly |
| TI-TXT | MSP430 / C2000 | yes | **opened** tolerantly |
| Tektronix hex | older programmers | yes | opened (round 1) |
| MOS Technology / Signetics / Atmel generic / ASCII-space / `$readmemh` | rare | partly | not added (no automotive tooling found) |
| ELF (bare-metal) | MCU tool chains, bootloaders | yes (gABI) | **opened** as joined flash images (`auto2_elf`) |
| VBF | flash files | no vendor spec (community) | round 1 |
| ODX-F / PDX | tester flash packages | ASAM/ISO 22901 (checked against odxtools) | **opened**: segments, target offsets, sessions, methods, external data, PDX catalogue |
| ODX-D/C/CS/V/E/M/FD | diagnostic databases | yes (ODX 2.2) | **listed** (`auto2_odx`): category, layers/items, counts |
| SWUpdate `.swu` | Linux ECUs, head units, gateways | yes (project docs) | **opened**, every image sha256 checked |
| TUF / Uptane metadata | OTA repositories | yes (specs) | **listed** (targets with length + sha256) |
| MCUboot | RTOS ECUs | yes | round 1 (Zephyr `.signed` is the same format) |
| A2L (ASAP2) | calibration | yes (keyword set; public readers) | **listed**: identity fields, symbol + address table |
| ARXML | AUTOSAR | yes (schema) | **listed**: SW components, BSW modules, implementations with versions |
| MDF 4 `.mf4` | measurement logs | yes (ASAM 4.1 blocks, asammdf) | **named + attachments extracted** (md5/size checked) |
| DCM | calibration data text | informal | **listed** |
| CBF/CFF (Caesar) | diagnostic descriptions / flash | no (reverse engineered) | named, closed (round 1) |
| FRF | tester flash packages | no (fixed-key cipher, key is vendor material) | not recognisable (no magic) |
| SGO, SMR-F | tester flash | no public layout found | not probed |
| QNX ETFS | head units | no | not probed |
| RT-Thread `.rbl` | RTOS OTA | only third-party snippets; header CRC and field list not confirmed | **not added** (would be a guess) |
| `.sbn`, Renesas `.rpk`, NXP `.s32`, Infineon HSM images, AUTOSAR "FOTA package" | MCU vendors | none found | not probed |
| CCP/XCP | bus protocols, not files | n/a | nothing to extract |
| HEX + A2L pairs | calibration | n/a | an A2L's `symbols.txt` and a joined `seg_<addr>.bin` carry the same addresses; pairing is left to the analyzers |
| Yocto `.wic` / AGL / GENIVI / Tizen IVI images | head units | yes | raw disk images: already opened by the partition + file-system handlers |
| Linux `.itb` with several configurations | boards, gateways | yes | images already extracted (`boot.py`, out of this lane); configuration listing not added |

## What each new handler does

### `auto2_hex.py` (handlers `auto2-hex`, formats `intel-hex` / `srec` / `ti-txt`)
Layouts: Intel HEX spec via Wikipedia and `srec_intel(5)`, `srec_motorola(5)`, `srec_ti_txt(5)`. Priority 55, above the strict reader in
`boot.py`, which stays as the fallback. Reads LF, CRLF, CR alone and mixed line endings, UTF-8 BOM, UTF-16 (with or
without BOM), lower case, whitespace, `0x1A`, banner/comment lines. A record with a bad length or checksum is dropped and
counted (`flash_bad_records`, warning, first bad line), the scan goes on. Reported: `flash_end_record: absent`,
`flash_records_after_end` (joined files; Intel base restarts at 0), `flash_address_wraps` (Intel segment offsets wrap
inside their 64 KiB segment, records wrap at the width of their S-record type or 32-bit linear space),
`flash_skipped_lines`, `srec_count_check` (S5/S6 against the data records read), `address_bits`. Overlaps: `flashimage`
(later record wins, reported). Output names and metadata equal the old reader's (`seg_<start>.bin`, `start`,
`start_address`, `header`).
Verified on independent data: SRecord 1.64 files (S1/S2/S3 with 16/24/32-bit addresses, Intel linear, TI-TXT) read back
byte for byte; the rest of the variants are built from those files or hand-built records (checksum helper in the test).
Random 70 KB blocks starting `:` or `S1`, hex dumps without `@address`, source files are not matched.

### `auto2_elf.py` (handler `auto2-elf-flash`, through the engine's appended-archive hook; the ELF stays a leaf)
`PT_LOAD` segments with bytes, by physical address (`p_paddr`; `p_vaddr` when every `p_paddr` is 0), joined with
`flashimage` into `image_<start>-<end>.bin` with `elf_segments` and `elf_machine` metadata. Section fallback (allocated
`PROGBITS`/`INIT_ARRAY`/... at `sh_addr`) when there are no program headers. Not taken: not `ET_EXEC`, any of
`PT_INTERP`/`PT_DYNAMIC`/`PT_GNU_STACK`, GNU/Linux or FreeBSD OS/ABI, kernel sections (`.init.text`, `__ksymtab`,
`.modinfo`). Verified against `arm-none-eabi-objcopy -O binary` of the same ELF (the real arm-none-eabi-gcc 13.2.1 output
with `.data` loaded in flash and running in RAM), plus synthetic ELF32/64 in both byte orders. 64-bit and big-endian are
exercised only with synthetic files.

### `odx.py` (extended) and `auto2_odx.py` (`pdx`, `odx-doc`)
ODX-F: the segments (`SOURCE-START-ADDRESS`, `UNCOMPRESSED-SIZE` or `SOURCE-END-ADDRESS`), `TARGET-ADDR-OFFSET`
(positive/negative), `LOGICAL-BLOCK-INDEX`, `SECURITYS` (`FW-SIGNATURE` -> `odx_signed`), session `CHECKSUMS`
(listed, not recomputed: the algorithm names are tool-specific), sessions (`odx_sessions`), external data files
(`odx_external_datafiles`, an `.external` entry), segment-level and multi-byte `ENCRYPT-COMPRESS-METHOD` (named closed).
A BINARY payload is placed at `start + target offset`; with several segments it is cut only when the sizes add up to the
payload exactly, otherwise it stays whole with a warning. Two memories with the same flash-data name no longer drop the
second. Layout checked against odxtools (MIT) writer templates and test file.
PDX: zip + `index.xml` catalogue checks (missing/unlisted files, counts by MIME type) and the flash data files of the
package annotated from their ODX-F (load address, closed methods, size check, unresolved files). Other ODX documents:
`layers.txt` (kind, short name, ID). Verified on `somersault.pdx` (public odxtools sample); the layer list equals
`odxtools list somersault.pdx`. **Not verified on a real ODX-F from an ECU supplier** (none public): the
SOURCE-START + TARGET-ADDR-OFFSET reading of BINARY data follows the ISO 22901-1 meaning of those fields as implemented by
odxtools and is guarded by the exact-size rule.

### `auto2_ota.py` (`swupdate`, `tuf-metadata`)
SWUpdate: cpio newc whose first member is `sw-description`; every image's `sha256` compared with the member
(`swu_sha256` verified / mismatch / absent), encrypted images named closed, `sw-description.sig` recorded as present and
unverified, missing images reported. Verified with packages written by GNU cpio 2.15 and `sha256sum`. TUF/Uptane:
real python-tuf metadata (root, targets, snapshot, timestamp) listed; signatures counted, not verified.

### `auto2_calib.py` (`a2l`, `arxml`, `mdf4`, `dcm`)
A2L read on the ASAP2 specification's own example; ARXML on two public demo files; MDF 4 against a file written by
asammdf 8.8.35 with a compressed and a stored attachment (extracted bytes equal the originals; the extracted A2L is
opened as an A2L); DCM on invented text only (no public sample found: **not verified on a real file**). MDF 3 is not
handled (different block layout).

## Not done, and why
RT-Thread `.rbl`, `.sbn`, `.rpk`, `.s32`, HSM images, AUTOSAR FOTA, SGO, SMR-F, ETFS, FRF: no public layout I could
confirm (see census); naming them would be guessing. VBF compression remains undecoded (auto.md). ODX-F checksums
are not recomputed (algorithm names are free text). Uptane/TUF signatures are not verified.

## Fuzzing
`python -m bench fuzz <handler> --seed 1` (45-120 s each). Clean (no findings): `auto2-hex` (4,707 inputs), `a2l`,
`arxml`, `mdf4`, `tuf-metadata`, `odx-doc`, `dcm` (the last two matched no seed, so only the probe was exercised).
Findings that are not handler defects: every `hang` (odx-f, auto2-elf-flash, swupdate, pdx) was a stall of the
harness while several fuzz runs shared a busy machine (traceback inside `mkdir` or the multiprocessing bootstrap; the
reported inputs extract in 0.04-0.7 s); and `untyped TypeError` on `pdx` and `swupdate`: the harness's `NullStore`
(`bench/fuzz.py`) returns no blob path, and these two handlers read their `index.xml` / `sw-description` member back from
the store after delegating to the zip/cpio reader. With a real store they work (tests); both read-backs are now also
guarded against entries without a digest. The two handlers are therefore only fuzzed up to that read-back; their
hostile cases are covered by `tests/test_auto2_odx.py` and `tests/test_auto2_ota.py` through the real extractor.
## Tests
`tests/test_auto2_hex.py`, `test_auto2_elf.py`, `test_odx.py`, `test_odx_cases.py`, `test_auto2_odx.py`,
`test_auto2_ota.py`, `test_auto2_calib.py` (plus the round-1 files).
