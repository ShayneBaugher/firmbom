# Round 6, lane u6/real: more public images through firmbom

Method as in `real4.md` and `real5.md`: download public images, run an extraction-only pass (`Extractor.scan`, the tree
written to `tree.jsonl`-like rows), classify every `data` leaf, untyped node, warning and limit, fix what is a bug or a
small missing format. Extraction-only runs, one image at a time, container timeout raised to 6 h (the default 1,800 s
is a wall-clock limit and the shared D: disk was running at 3-5 MB/s with 100-130 ms per read during these runs).
No image is committed; the one fixture is a cbfstool-built ROM (`tests/fixtures/real6/README.md`).

## Images

| Image | Source | Size | Result |
|---|---|---|---|
| webOS OSE 2.28.0 raspberrypi4-64 `.wic` | github.com/webosose/build-webos (round 5's download) | 3.9 GB | extraction only, 6,056 s on the loaded machine: 283,242 nodes (253,164 files, 25,806 symlinks, 4,272 dirs), 0 limits, 0 errors, 0 warnings, 0 containers not extracted. MBR, FAT boot partition (kernel `Image` as PE, dtbs, `start*.elf` pieces), ext4 root; 2,316 ELF, 1,537 gzip (all opened), 156 xz, 77 Chromium paks (opened by the round-5 reader), 241,708 text. 4,122 `data` leaves and 224 untyped files classified below. With the default 1,800 s container timeout the ext4 is cut off (round 5's "stopped without a result" was this): 14,996 nodes and one `container extraction timed out` limit |
| AGL IVI demo (Qt) raspberrypi4-64 `.wic.zst`, release `walleye` 22.91.0 | download.automotivelinux.org/AGL/release/walleye/22.91.0 | 1.2 GB (zst), 7.5 GB image | NOT finished. The wic decodes (zstd) to a 7.5 GB image, the ext4 root (92,749 inodes in use) was being extracted: 82,889 files in the blob store after 7 h 20 min with the disk saturated by other sessions; I stopped it. No classification. Partition layout and the zstd stage worked (the 136 MB FAT boot partition and the ext4 were identified) |
| Intel IFWI/CSME in fwupd capsules: Framework Laptop 12 (13th gen) CSME ACD, same machine's system firmware, StarBook MkVI (coreboot), Dell Latitude 5350 | fwupd.org (LVFS) | 5.7, 36, 34, 30 MB | extraction only, 35-40 s each, no limits and no errors. See "Intel firmware" below |
| BeaglePlay Debian 11.6 minimal arm64 `.img.xz` | rcn-ee.com/rootfs/bb.org/testing/2023-04-06 | 545 MB (xz) | extraction only, 1,278 s: 55,142 nodes, 0 limits, 0 errors, 0 containers not extracted. xz image, MBR, FAT boot partition and ext4 root; 12,240 ELF, 4,293 gzip and 3,050 xz members opened, 307 dtbs, 11 FIT images, 5 TI K3 boot images, Realtek firmware containers. 4,312 `data` leaves, all closed by design: TZif (1,164), `.pyc` (1,152), Linux console fonts (~450), linux-firmware blobs (`.bin/.fw/.ucode/.dfu/.sfi/.ddc`, ~1,200: vendor firmware without public layout), vim spell/keymap files, GPG keyrings, DER test vectors, a git pack (`.pack`, `.idx`) of a source checkout under `/opt/source` (only its zlib objects are carved; a git pack reader would be a small missing format, left) |

Looked for and not scanned: NXP and TI SDK images need a login (the TI link returns a login page); NuttX / RT-Thread /
FreeRTOS publish no prebuilt public images (same as round 5); AGL `h3ulcb`/`raspberrypi5` and the other AGL boards are
the same Yocto layout as the one scanned partway.

## webOS: the `data` leaves and untyped nodes

4,122 `data` and 224 untyped files, by header:

| Class | Count | Disposition |
|---|---|---|
| TZif zone files (`/var/luna/preferences/zoneinfo/**`, `usr/share/zoneinfo`, magic `TZif`) | 1,870 | closed by design: a leaf table, no members |
| CPython bytecode (`__pycache__/*.pyc`) | 1,550 | closed by design: marshalled code objects |
| Linux console fonts (`.psf`, `.psfu`, `.fnt`, `.cp`, `.08/.14/.16`, mostly from `.gz` members which were opened) | ~290 | closed by design: bitmap fonts |
| pdf.js CMaps (`.bcmap`), Foxit Type 1 `.pfb`, X cursors (`Xcur`) | ~250 | closed by design |
| MP4 media (`ftyp`, typed `data`), PCM sounds, snowboy model, `.npy` | ~110 | closed by design (media/model blobs) |
| GObject typelibs, Qt `.qm`, `mime.cache`, `modules.alias.bin`, `.chk`, `.clm_blob`, `.hcd`, firmware blobs, `.db` files | ~100 | closed by design |
| Raspberry Pi `start*.elf` pieces, `fixup.dat`, `bootcode.bin` | ~25 | closed by design (VideoCore firmware, no public layout) |
| 224 untyped files: source and data files whose first KiB is neither text nor a known magic (`.list`, `.py` with a NUL-free but odd first bytes, `.frag`, `.typed`) | 224 | not a defect: short files, empty files and files starting with non-UTF-8 bytes |

No missing container format was found in webOS. A leaf identifier for the common closed formats (TZif, pyc, PSF,
ISO-BMFF) would turn `data` into a name but is a labelling change in `extract/identify.py` that the analysis stage's
skip lists would have to learn about; left unchanged and recorded here.

Where the time goes (webOS, 6,056 s): not CPU. The main process used about 6 minutes of CPU in 100 minutes; the rest
was waiting on D: (random reads and small-file writes for 280 k blobs, Windows Defender scanning each one). The
extraction itself needs a quiet disk, which is the generic finding: on this machine the wall-clock
`container_timeout_s` (1,800 s) turns a slow disk into a "limit hit", so a 220 k-file ext4 can never complete under
default settings when the disk is shared.

## Intel firmware (fwupd capsules)

| Capsule | Nodes | Result |
|---|---|---|
| Framework Laptop 12 CSME ACD (5.7 MB) | 108 | cab, FMP auth image, `intel-fpt` (10 partitions) and `intel-cpd` opened; the 91 `data` leaves are the Huffman modules (`*.huff`, closed: Intel's tables are not public), manifests (`*.man`, `*.met`), `MFS.bin` and the empty FPT slots (`0xFF`). No limits, no warnings |
| StarBook MkVI coreboot (34 MB) | 245 | cab, FMP auth image, flash descriptor (`intel_ifd`), CSME region (FPT + 10 CPD), BIOS region as CBFS, the FSP-M volume (FV with 11 TE and PE modules). New: the CBFS `fallback/payload` (1.6 MB, a coreboot payload with one LZMA segment) is now opened and its 10.6 MB segment is a UEFI firmware volume with 75 PE modules (item 1 below). 144 `data` leaves: raw coreboot stages (`bootblock`, `romstage`, `ramstage`, `postcar`: uncompressed stages), `dsdt.aml`, `vbt.bin`, `intel_fit`, microcode, SBOM stub, `depex-*.bin` and `raw.bin` sections of FSP modules (dependency expressions, closed by design) |
| Framework Laptop 12 system firmware (36 MB) | 1,607 | cab, FMP auth image, IFD, CSME (FPT/CPD), BIOS region with 21 FVs, 382 PE modules, 12 TE modules. 660 `data` leaves are dependency expressions (`depex-N.bin`), SSDT/ACPI sections (66), raw GUID sections; no limits |
| Dell Latitude 5350 (QS firmware, 30 MB) | 833 | see finding 2 |

### Findings

| # | Region | Class | Disposition |
|---|---|---|---|
| 1 | coreboot payload (the `payload` file inside a CBFS: segment table with `CODE`/`DATA`/`BSS`/`PARA`/`ENTR`, LZMA or LZ4 per segment) stayed one `data` file; the StarBook payload hides a 10.6 MB UEFI firmware volume (75 PE modules) | missing format | added `handlers/real6_cbpayload.py` (`cbfs-payload`), see below |
| 2 | Dell Latitude 5350 capsule: `firmware.bin` is a UEFI capsule (header size 0x1000, vendor GUID `88CF10BD-82F8-47CF-B863-D216F2E4CAB2` as the first field) whose payload is chunked zlib streams; it ends as `carved` pieces, 3.2 MB of high-entropy gap, and the decompressed 59 MB image has 20 `FFS file at ... overruns the volume` warnings, 10 FVs whose `FirmwareVolumeImage` LZMA sections report `LZMA: Corrupt input data` (129,567-byte and 731,992-byte streams, props `5D`, 16 MB dictionary, size field consistent with the header) and 7 FVs that "yielded no members" | open (bug or missing format, not diagnosed) | not fixed. The same A/B copies repeat (19 identical CPD partitions). Suspects: the carved FV window is shorter than the FV (so the LZMA stream is cut and the FFS file "overruns"), or the capsule's chunk table is needed to re-join the zlib pieces. The Dell capsule layout is not documented in anything I could cite, so I did not guess one. Recorded for a round with a reference decoder |
| 3 | two small zlib streams in that image: `damaged stream: incorrect data check` | same as 2 | open |

## Added or changed

- `extract/handlers/real6_cbpayload.py`: handler `cbfs-payload`. Layout: coreboot `util/cbfstool` payload loader (28-byte
  big-endian segment descriptors, compression 0/1/2 = none/LZMA/LZ4 frame as in CBFS files). A probe checks the whole
  table: known segment types, ENTR terminator, each data segment inside the file and after the table, `len == mem_len`
  for uncompressed segments. A decoded segment is emitted only when its length equals `mem_len`; otherwise it is kept as
  `seg-N-<type>-0x<load>.bin.compressed` with a warning. BSS and the entry point go to the metadata. `carvable = False`
  (four ASCII bytes are not a signature inside a blob; it is found as a whole CBFS member).
- Verification: `cbfstool` 4.15 (Debian `coreboot-utils`, built in WSL) made a ROM with an LZMA and an LZ4 payload from
  known inputs; the decoded segments have the SHA-256 of the inputs given to `cbfstool`. On real data the StarBook
  payload decodes to exactly `mem_len` bytes (10,616,832) and the result is a firmware volume that opens.
- Tests: `tests/test_real6_cbpayload.py` (8 pass); `tests/test_size_ratchet.py` and `tests/test_architecture.py` pass.
  Fixture: `tests/fixtures/real6/cbfs-payloads.rom.gz` (14 KB).
- Fuzz: `python -m bench fuzz cbfs-payload` was started and stopped: it rebuilds the corpus magic index (a large
  scan), which the brief forbids on the shared machine. Instead 3,002 mutations (truncation, bit flips, 0xFF and 0x00
  words in the table, appended bytes) of a stored and an LZMA payload were probed and extracted: no exception other
  than `NotThisFormat`. Run `bench fuzz cbfs-payload` where the index is cached.

## Not done

- AGL IVI image (above): the extraction takes more than 7 h on this machine, I stopped it.
- Dell capsule (finding 2).
- BeagleBone/TI/NXP SDK images beyond the one Debian BeaglePlay image; no NuttX/RT-Thread/FreeRTOS images exist as public prebuilts.
- The `container_timeout_s` default is wall-clock, so a slow shared disk causes a "limit" on large images. A
  coordinator decision: either document the setting for big images or make the limit count CPU time of the worker
  (outside this lane: `extract/base.py`).
