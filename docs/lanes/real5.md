# Round 5, lane u5/real: public images through firmbom

Method as in round 4 (`real4.md`): download public images, scan each with this worktree's `src` (full `firmbom scan`,
or, from the middle of the round, an extraction-only run of `Extractor.scan` that writes the tree, to spend the time on
extraction and not on analysis), classify every region that ended as `data`/unknown or opened with a warning, fix what
is a bug or a small missing format. No image is committed; the few fixtures are cuts or rebuilds
(`tests/fixtures/real5/README.md`).

## Images

| Image | Source | Size | Result |
|---|---|---|---|
| Ubuntu Core 24 arm64+raspi (rescan after round 4's zstd fix) | cdimage.ubuntu.com | 329 MB (xz) | full scan: 6,832/6,849 executables identified, 0 containers not extracted; the kernel initrd opens; one limit (carve probe budget on the FAT seed partition) fixed (1) |
| Chrome OS recovery `elm` (MT8173), R16503 | dl.google.com | 732 MB (zip), 2.3 GB | full scan: GPT, kernel partitions (keyblock, FIT, lz4 kernel, initramfs), ext2 root, firmware payload (CBFS); findings 2-4, 7 |
| comma AGNOS (Qualcomm sdm845 car computer): xbl, abl, aop, devcfg, boot, system | commadist.azureedge.net (`agnos.json`) | 480 MB system (xz), 2 GB | extraction only: 60,061 nodes, no limits, one warning (finding 6) |
| Zephyr prebuilt demos: devbis/zephyr-tlsr8258 Zigbee images, roperscrossroads/zephyr-builds, AspeedTech `ast1030-evb-demo` | github.com releases | 10 MB | MCUboot images, UF2, ELF opened; raw Cortex-M / ESP / AST1030 images are raw code (closed by design) |
| UEFI/FMP capsules: Adlink Express-PTL system firmware, Lenovo Intel ME 16.1 (consumer, corporate), Acer GN100 EC | fwupd.org (LVFS) | 29 MB | cab, capsule, firmware volumes opened; findings 5, 8, 9 |

## Findings

| # | Region | Class | Disposition |
|---|---|---|---|
| 1 | A 1.2 GB FAT partition 16 KiB longer than its volume was treated as a flash dump: the whole image was carved and the probe budget ran out | bug | fixed (`engine.py`): a FAT/exFAT/NTFS/ext volume that ends within min(1 MiB, size/256) of the file is opened in place; the tail is a recorded gap |
| 2 | An empty ESP (`EFI-SYSTEM`, a formatted FAT16 with no files) reported "not extracted: unknown format" | bug | fixed (`fs_b.py`, `engine.py`): empty root and empty allocation table mean `empty_volume`; a wiped directory with clusters in use is still reported |
| 3 | A firmware `VBLOCK` (coreboot FMAP) read as a Chrome OS kernel: "body layout does not match the preamble" | bug | fixed (`and3_cros.py`): a `vb2_fw_preamble` is recognised by its subkey and named a firmware vblock |
| 4 | Chromium `.pak` resource packs (Chrome, QtWebEngine, CEF) were carved for gzip/zlib streams, not opened; one (`resources.pak`) hit the carve limit | missing format | added `real5_pak.py` (`chromium-pak`, v4/v5): resources, aliases, gzip and Brotli resources. Compared with the grit reader on 7 ChromeOS locale paks, `chrome_100_percent.pak` and `resources.pak` (8,475 resources, 1,432 Brotli): no difference |
| 5 | x64 UEFI TE modules (PEI phase) ended as data: the section data sits 40 bytes later than round 4's aarch64 sample | bug | fixed (`real4_te.py`): the bias (0 or 40) is chosen by the layout; all 124 TE modules of the Adlink firmware open |
| 6 | Qualcomm XBL: GUID section `1D301FE9-...` "not decoded" | missing format | fixed (`uefi.py`): it is a gzip member |
| 7 | ChromeOS `ROOT-B`, `RWFW`, `KERN-C`, `ROOT-C`, `reserved`: data | closed by design | all zero (empty slots) |
| 8 | FMP capsule payloads (signature + firmware) were one opaque file | missing format | added `real5_fmpauth.py` (`fmp-auth-image`): `signature.p7s` (PKCS#7, not verified) and `payload.bin` |
| 9 | Intel ME/CSME firmware (FPT and CPD) was opaque | missing format | added `real5_intelme.py` (`intel-fpt`, `intel-cpd`): partitions, modules, manifest version (16.1.43.2953, equal to the version in the vendor file name); Huffman modules kept as `.huff`, closed (Intel's tables are not public). Not cross-checked against me_cleaner/MEAnalyzer (not run) |
| 10 | arm64 Linux `Image` (ChromeOS kernels) listed as unknown structured data | closed by design | raw kernel image; its initramfs is found by carving and its version read from strings |
| 11 | Tizen `hal.img` rpm Berkeley DB yields no components | outside the lane (analyze) | unchanged since round 4: the rpm detector does not look under `lib/rpm` of the HAL root |

## Added or changed

- `extract/engine.py`: volume-with-tail rule (`FS_TAIL_FORMATS`), empty volume accepted.
- `extract/handlers/fs_b.py` (FAT empty volume), `and3_cros.py` (firmware preamble), `uefi.py` (gzip section),
  `real4_te.py` (data bias, section table placement).
- New: `handlers/real5_pak.py`, `real5_fmpauth.py`, `real5_intelme.py`.
- Tests: `tests/test_real5_tail.py`; fixtures `tests/fixtures/real5/`.
- Fuzz: `bench fuzz` not run (it rebuilds the corpus magic index); 1,200-1,500 mutations per new or changed reader
  (truncation, byte and 0xFF/0x00 word damage) raised nothing but `NotThisFormat`.
