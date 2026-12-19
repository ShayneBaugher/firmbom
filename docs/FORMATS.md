# Formats firmbom unpacks

The extractor (`src/firmbom/extract`) and what it opens. `firmbom formats` prints the registered handlers.

*Moved from the README on 2026-12-13; the README links here.*

## Unpacking

**Unpack everything, recursively.** Each format has a handler (identified at offset 0, or *carved* out of
   unknown blobs by magic + strong header validation). Third-party parsers run in an isolated worker process
   with a timeout. Every byte that could not be explained is recorded as a gap, and gaps are scanned too.
   - Archives and compression: zip/apk/jar, tar, cpio, ar, gzip, zlib, bzip2, xz, lzma, zstd, lz4, lzop,
     RAR (1.5-4.x and RAR5, own pure-Python decoder: RAR 1.5, LZ + the standard filters, PPMd text mode, solid and
     multi-volume sets, SFX; encrypted entries are reported), 7z (PPMd, pure Python with model memory capped at
     64 MiB; BCJ2 four-stream folders), Unix compress (.Z), Snappy (framed), LZH/LHA, ARJ; UPX-packed ELF
     (i386, x86-64, ARM, AArch64, MIPS, PPC) and PE32/PE32+ executables are unpacked (NRV2B/D/E, LZMA, deflate;
     both checksums verified; filters and variants it cannot undo are reported); Pack200 and dump(8) volumes are
     recognised and reported.
   - Installers (never run): MSI/MSM/MSP (OLE compound file, File/Component/Directory tables, embedded cabs with
     members at their install paths, product identity), NSIS (deflate/bzip2/LZMA, solid and not, file names from the
     script), Inno Setup 5.x/6.x (the x86 call filter undone, checked against the entry checksum), WiX Burn bundles,
     Wise 6-9 (install paths from WiseScript), InstallShield cabinets (v3-v20) and `setup.exe` launchers (the
     cabinets, MSIs and zips they carry are carved out), install4j and IzPack (packs expanded; Pack200 reported),
     self-extracting archives in a PE overlay (7z, rar, zip, cab, xz, gz, bz2), makeself and other shell-script
     installers, VMware VIB (descriptor.xml); InstallAnywhere/BitRock markers are recognised and reported.
   - Filesystems: squashfs (incl. truncated images), ext2/3/4, EROFS (incl. compressed: LZ4, MicroLZMA, DEFLATE,
     Zstandard; big pclusters, tail packing, fragments), cramfs, romfs, JFFS2, UBI/UBIFS, FAT, exFAT, NTFS (incl.
     LZNT1-compressed and sparse files), ISO 9660, UDF 1.02-2.60 (incl. bridge discs and the metadata partition),
     HFS+/HFSX (incl. decmpfs zlib/LZVN/LZFSE compression), APFS (unencrypted volumes), YAFFS2, QNX4, QNX6, QNX IFS
     (plain, zlib, LZO, UCL), UFS1/UFS2 (both endians) with BSD disklabels, Btrfs (single device; zlib/LZO/zstd;
     subvolumes), F2FS (inline data and dentries; compressed and encrypted inodes reported), LittleFS v2, WIM (stored and XPRESS; LZX unverified, LZMS reported), 7z, asar,
     PyInstaller.
   - Apple: XAR and flat `.pkg` (pbzx/gzip payloads, package identity), UDIF `.dmg` (raw, zero, ADC, zlib, bzip2,
     xz, LZFSE/LZVN chunks), `.sparseimage`, Apple Partition Map. Classic HFS and encrypted DMGs are reported.
   - Disk and VM images: QCOW2, VMDK, VHD, VHDX (dynamic and fixed; differencing reported), VDI, OVA.
   - Partitions and boot: MBR, GPT, Android sparse/boot/vendor_boot/super/OTA payload, U-Boot uImage, FIT,
     TRX, Linux bzImage, Intel HEX, Motorola S-record, UEFI firmware volumes (FFS files and sections, LZMA,
     EFI/Tiano compression, nested volumes), Arm FIP, ESP-IDF partition tables, MCUboot images, Windows CE
     B000FF ROMs (modules and files from the ROM TOC), VBF ECU flash files, ASAM ODX-F flash data (`.odx-f`,
     inside `.pdx`), RPM packages, UEFI capsules (FMP, AMI Aptio, generic/Intel, Windows UX) and Brotli FFS
     sections (with the optional `brotli` module), and vendor wrappers (MediaTek, SEAMA, Netgear CHK, Huawei
     UPDATE.APP, Rockchip RKFW/RKAF, Amlogic, Ubiquiti UBNT/PART images, Ambarella partitions (GoPro and other
     cameras), DJI xV4 packages and IM*H modules, cable-modem PKCS#7 code files and Broadcom ProgramStore, the
     compressed system image inside a Cisco IOS loader ELF). Encrypted DJI modules are flagged, not decoded.
   - Mobile apps: Android APK/AAB/APEX/APKS/XAPK (binary manifest, signing block, DEX, native libraries per ABI,
     Flutter Dart packages and engine, React Native Hermes version; compact DEX is read) and iOS IPA / `.app`
     (Info.plist of the app, extensions and frameworks, Mach-O and entitlements, `embedded.mobileprovision`,
     statically linked CocoaPods/SwiftPM libraries by Swift module and ObjC class names). FairPlay-encrypted
     binaries are flagged, not decrypted. Measured by `bench/mobile` (9 open-source apps).
   - A/B copies are deduplicated by content hash; limits on depth, size, entries, time and compression ratio
     keep hostile inputs bounded.

## Added in the third unpack round of 2026-12-16

Lane notes: [engine3](lanes/engine3.md), [soc3](lanes/soc3.md), [android3](lanes/android3.md),
[auto3](lanes/auto3.md), [fs3](lanes/fs3.md), [codec3](lanes/codec3.md).

- **Magicless formats and typed-data gaps** (engine3): a `blind = True` handler flag lets the engine try a decoder on an
  unexplained blob (accepted only on an exact length, checksum or size prefix): raw brotli and LZ4 blocks. TRX (either
  CRC), Xiaomi HDR, HP BDL and IPKG, Instar HD, QCA LZMA, uzip, LZFSE streams, QNX deflate (LZO1X, UCL), NuttX CROMFS;
  PAR2 named with its file list; QNAP, Alpha WRGG03 and Autel ECC named closed. A zip (also zip64) behind a long header
  is found from its end record, and a v7 tar from its own checksum.
- **SoC and RTOS images** (soc3): Renesas R-Car SA0 and SA6 tables, Broadcom BCM63xx image tag (CRCs checked), Realtek
  WLAN firmware headers and Bluetooth epatch v1 and v2. Tegra, Sigmastar, Novatek, Ingenic, VxWorks, INTEGRITY and AURIX
  stay closed (no public layout or sample).
- **Android and updates** (android3): APK v2/v3 signing blocks (digests recomputed, signatures checked, certificates
  listed), APEX/CAPEX manifests, OTA metadata and fastboot facts, bootconfig footers and parser, vendor_boot ramdisk
  types, Chrome OS kernel partitions, Mender artifacts (hashes checked), f2fs compressed files (LZ4, LZO, Zstandard).
- **Automotive** (auto3): FIT hashes recomputed, configurations listed, signatures named; DBC, KCD and LDF listings; MDF 3
  and MDF 4 channel lists; AUTOSAR Adaptive manifests and SOME/IP instances; ODX-D services and DTCs; DLT logs.
  FRF, SGO, SMR-F, flash-job `.cfg` and RH850/TC3xx flash images stay closed (no public layout).
- **File systems and disks** (fs3): squashfs 1.0 and yaffs1 read; ext2/3/4 from a backup superblock with journal replay;
  FAT with a damaged first table; EWF segment sets across a container; QCOW2 zstd clusters; btrfs send streams; LVM2, md
  RAID and BitLocker named with header facts. NILFS2, JFS, bcachefs, ZFS, WIM LZMS stay named.
- **Codecs and fuzzing** (codec3): zisofs, zip Shrink, Reduce and Implode, ARC (methods 1, 2, 3, 8, 9), bzip3 named;
  `bench.fuzzall` caches its seed index by content hash and ships seeds for 47 more handlers.

## Added in the second unpack round of 2026-12-15 / 16

Lane notes: [auto2](lanes/auto2.md), [soc](lanes/soc.md), [android](lanes/android.md), [codec](lanes/codec.md),
[harden](lanes/harden.md) (the gap table for the next round).

- **Automotive containers** (auto2): tolerant Intel HEX / S-record / TI-TXT (any line ending, BOM, UTF-16, bad records
  dropped and counted, missing end record and address wraps reported); bare-metal ELF program headers joined by
  physical address into flash images; ODX-F segments, target offsets, sessions and closed methods; PDX catalogue check
  and external-data resolution; ODX-D/C/CS/V/E/M/FD listed; SWUpdate `.swu` (image sha256 checked) and TUF/Uptane
  metadata; A2L, ARXML, DCM, and MDF 4 attachments.
- **SoC boot images** (soc): Qualcomm MBN (ELF with hash segment, v3 to v7; segment digests recomputed), NXP i.MX IVT
  and AHAB, Rockchip ID block / RKNS / loader, MediaTek GFH / device headers / scatter files, Allwinner eGON and TOC0,
  TI K3 certificates, AIS and OMAP MLO, Samsung Exynos SPL, Marvell kwbimage, Qualcomm Firehose XML.
- **Android and updates** (android): AVB vbmeta and footers (hash, hash tree and signature checked; footer stripped so
  the inner file system opens), DT table images, A/B `payload.bin` (operation and partition hashes checked,
  incremental partitions named with the base they need), `super` in every metadata slot, boot / init_boot v0 to v4,
  sparse images with CRC chunks and split parts.
- **Codecs and archives** (codec): lzip, zstd and lz4 frame lengths and skippable frames, concatenated xz and bzip2,
  xz ARM64 and RISC-V filters, Deflate64 and XZ/zstd zip methods, zips without a central directory, 7z coder chains,
  lrzip LZO back end, lzop checksums, GNU thin ar named, legacy code pages in cpio names, damaged later LHA headers.
- **Hardening** (harden): `bench.fuzzall` over every handler; LZH CRC, UDF behind a header, EWF multi-segment sets,
  cpio wide modes, YAFFS2 NAND geometries, big-endian Minix, UFS2, v7 tar, zip names that differ, many typed errors
  and resource limits.
## Added in the unpack round of 2026-12-15

What each format does, how it was checked, and what stays closed are in the lane notes under
[docs/lanes/](lanes/). "Opened" formats were checked against a reference tool's output unless the lane notes say
"not verified on a real sample"; "named" formats are identified and reported with the reason they stay closed.

- **Automotive and text flash** ([auto](lanes/auto.md)): VBF compressed or encrypted blocks are named, not
  emitted as code; zero-length blocks, any keyword case, header-only files, a cut last block, leading BOM or
  comments, and the `file_checksum` (CRC-32) check. VBF, Intel HEX, S-record, TI-TXT and ODX-F segments are joined
  by address into flash images (gaps up to 64 KiB filled with 0xFF; overlaps reported). Tektronix hex (standard and
  extended) is opened. Caesar CBF/CFF containers are named.
- **MCU, RTOS and boot flash** ([mcu](lanes/mcu.md)): UF2, SPIFFS (layout found from the data), ESP-IDF
  wear-levelled FAT, LittleFS v1, coreboot CBFS, Intel flash descriptor regions, qpress and LZF block files are
  opened; VxWorks dosFs is named and read as FAT; JFFS2 and squashfs behind NAND spare (OOB) bytes, besides UBI.
  Decoders in `extract/codecs/`: heatshrink, FastLZ, LZF, LZJB, QuickLZ, LZSS, LZ4 block.
- **File systems and disk images** ([fs](lanes/fs.md)): XFS v4/v5, Minix v1-v3 and ReiserFS 3.6 are read;
  Partclone, QED, Parallels, EWF/E01, CHD v5 (zlib, lzma, huff), CSO/ZSO and Proxmox VMA are opened into their
  disks. LUKS, bcachefs, ZFS, JFS, NILFS2, AXFS, NRG and MDS are named with their header facts.
- **Archives and updates** ([archive](lanes/archive.md)): split and multi-part archives (`.001`, `.part-aa`,
  spanned zip) are joined wherever their parts are found; Android backups (unencrypted), lrzip, ZOO and casync
  `.catar` are opened; OSTree repositories are checked out into their commit trees; RAUC bundles are split into
  the file system and its CMS signature. ACE, StuffIt, ALZ, EGG, ZPAQ, encrypted Android backups and delta
  updates (bsdiff, VCDIFF, Zucchini, casync index, with the base each needs) are named.
- **Odd headers and salvage** ([salvage](lanes/salvage.md)): formats found only at the start of a file are also
  tried behind unknown headers and in gaps; unknown vendor headers are described (size, length field, checksum);
  byte-swapped, bit-reversed, interleaved (one file or hi/lo pairs) and XOR-masked data, header-less LZMA and
  deflate streams, and squashfs/cramfs/JFFS2/uImage/UBI with altered magics are opened when the result validates
  with the format's own handler. Every region nothing explains is listed with its entropy and up to three closest
  guesses (`unknown_regions`).

## Deep extraction

```sh
firmbom scan vendor-release.tar.gz --deep-extract -o report
```

Install [unblob](https://github.com/onekey-sec/unblob#installation) and/or
[Binwalk v3](https://github.com/ReFirmLabs/binwalk#installation) on the same system as firmbom and put their
executables on `PATH`. On Windows, run firmbom and unblob together in a Linux environment such as WSL.
unblob uses its own format-specific extractor dependencies.

firmbom opens supported formats first. unblob can recover files from unresolved containers and byte ranges.
Binwalk scans the remaining bytes for signatures, and firmbom validates supported hits with its own parsers.
firmbom queues recovered files for further unpacking, including nested archives and multiple images inside a release.
Tool failures are reported for the affected image and the scan continues.

`scan.json` and the HTML report show each recovery's image path, tool, and offset within its parent image.
They also show remaining gaps and unverified Binwalk signatures. Package versions still require component evidence.

## Added in the fourth unpack round of 2026-12-16

Details and open items per lane are in `docs/lanes/{engine4,codec4,fs4,harden4,real4}.md`.

- **Multi-file sets (sibling hook):** Android sparse image sets (`android-sparse-set`), Qualcomm `rawprogram`/`patch` flash sets (`qcom-flash-set`), EWF member sets; zip64 measured after offset 0; Trx handler accepts both CRC conventions; OSTree static deltas named with the base commit they need.
- **Codecs and deltas:** bsdiff40/BSDIFF43, PKWARE DCL implode (zip method 10), LZNT1 and single-block Xpress-Huffman (codec only). imgdiff and Android COW v1-v3 are named, not applied.
- **File systems:** NILFS2, JFS, UDF virtual (VAT) partitions, WIM LZMS and solid/ESD resources. ext4 fscrypt directories and ReFS are named. bcachefs and ZFS stay closed.
- **Real images:** U-Boot script images give the script, UEFI TE images become PE, UEFI NVRAM variable stores list variables and Secure Boot certificates, ext fast symlinks with an xattr block, large first zstd blocks in initramfs.
- **Hardening:** lzop, ELF-appended zip, WinCE over-allocation, `ar` behind a pad; fuzz fixtures in `tests/fixtures/hard/found/`.
## Added in the fifth unpack round of 2026-12-16

Details and open items per lane are in `docs/lanes/{codec5,fs5,engine5,harden5,real5}.md`.

- **Codecs:** zip PPMd var. I (method 98; freeze restore named), aPLib stream and `AP32` container.
- **File systems:** squashfs 2.x/3.x little-endian `zlqs` variant, LVM2 logical volumes lying on one physical volume, raw wear-levelled FAT dumps.
- **Sets:** RAR volume sets that are members of a container (`rar-volume-set`); split files and EWF use the engine's sibling list.
- **Firmware:** UEFI module facts (`pe_module`), TE data offset by layout, gzip GUID sections, FMP authenticated capsule payloads, Intel ME flash and code partitions (Huffman modules named closed), Chromium `.pak`, ChromeOS firmware vblocks, FAT volumes that end short of their partition.
- **Hardening:** fuzz seeds for round-4 readers, set-handler fuzz inputs, flash XML cut-off warning, `ar` with a bad first header is carved.
## Added in the sixth unpack round of 2026-12-17

Details per lane are in `docs/lanes/{codec6,fs6,harden6}.md`. The Android Automotive and real-image lanes had not finished; only their committed engine work is in.

- **Codecs:** ZPAQ (journaling and streaming archives, levels 1-2), Quantum (CAB type 2 folders extracted), LZS (decoder only), joined `.gz.01`/`.gz.02` parts.
- **File systems:** HFS+ extended attributes and resource forks as members, LVM2 volume groups across several PV files (linear and striped), ZFS single-vdev pools (labels, uberblock, MOS, ZPL; RAID-Z, encryption and snapshots closed).
- **Engine (Android Automotive system image):** a volume followed by a large tail opens in place and only the tail is carved; keyless `vbmeta` is reported as opened empty; Android binary XML/resource tables, DER, Java serialization and TrueType collections are named; carve skips hits a handler's header test rejects, so zero-heavy model files no longer spend the probe budget. Re-extraction of the 5.9 GB image: 124,265 nodes, no limits hit.
- **Hardening:** seeds and hostile-input tests for the round-5 readers; the legacy squashfs LZMA dictionary is sized by the block's output; FMP auth checks the PKCS#7 OID.
## Added in the seventh unpack round of 2026-12-17

Details per lane are in `docs/lanes/{speed7,auto7,codec7,fs7,harden7}.md`.

- **Codecs:** LZHAM (`LZH0` files, checked against the reference codec), Windows MAM files (`MAM\x04` Prefetch, `MAM\x84` SuperFetch) with multi-block Xpress-Huffman. LZX delta and a verified LZS producer are still missing.
- **File systems:** bcachefs (one-device clean volumes, format 1.0-1.4; subvolumes, snapshots, reflinks, checksums, lz4/gzip/zstd), ZFS mirror, RAID-Z1/2/3, striped top-levels and gang blocks (`zfs-vdev-set`), LVM2 thin pools, thin snapshots and classic COW snapshots. APFS snapshots are blocked: no tool here writes them.
- **Automotive:** ARXML with only definitions, empty ARXML/KCD documents are opened (not reported unextracted); small raw Cortex-M images no longer trip the transform pass cap; a full A/B OTA (18 partitions, all hashes verified) opens.
- **Limits:** `max_file_bytes` defaults to 16 GiB (was 8 GiB) so a decompressed automotive `.wic` is no longer refused.
- **Speed:** small blobs are hashed in memory and created in one open; ScanView caches small leaf reads. Output is byte-identical.
- **Hardening:** seeds and hostile tests for round 5-6 readers; ZPAQ bomb fixture.
## Added in the eighth unpack round of 2026-12-17

Details per lane are in `docs/lanes/{engine8,speed8,real8,fs8,harden8}.md`.

- **Engine:** the container time allowance is work-based (CPU plus I/O the scan itself used, not time waiting on other programs), grows with source size (1 s per MiB, ceiling 6 h) and the warning names the limit that stopped it; a whole xz/zstd stream stopped by a size limit is no longer carved (its index states the stream); small stored files are identified from memory; docker/OCI archives list an optional merged layer view with whiteouts (`Limits.oci_merged_view`, off by default).
- **Formats:** git packs and pack indexes (`git-pack`, `git-pack-index`): newest commit's tree as `worktree/`, history under `history/`; ZFS RAID-Z2/3 rebuild from P, Q and R parity; LVM2 thin pools spread over several PV files.
- **Speed:** Capstone sweeps read the decoder's result array (-37% CPU on a RouterOS scan, byte-identical output).
- **Hardening:** the fuzz seed index is one read pass per image, saved as it goes, and shared across runs (the round-7 fuzz runs never finished because of it); LZMA-alone dictionaries in coreboot payloads and CBFS files are sized to the output (a 4 GiB dictionary claim raised MemoryError).
- **Open:** a "named leaf" annotation for raw images that must stay visible to detectors (raw Cortex-M `.bin`), `weakness/absint.py` still decodes with the slow path, AGL images still need hours on a slow disk.
## Added in the ninth unpack round of 2026-12-17

Details per lane are in `docs/lanes/{engine9,speed9,real9,codec9,harden9}.md`.

- **Engine:** a named-leaf annotation (`Handler.named_leaf`) names a raw image without marking it extracted, so detectors still scan it; first user is `cortexm-image` (raw Cortex-M `.bin` by its vector table, checked on real STM32 images and arm-none-eabi-gcc output). `--oci-merged-view` on `firmbom scan`. Salvage speculative decodes count CPU and I/O work, not time waiting on the disk.
- **Formats:** Linux swap areas (opened empty), ARM zImage (gzip/xz payload decoded), hybrid ISO images (open as their ISO tree), imgdiff IMGDIFF2 patches rebuilt from an old image (checked against AOSP imgdiff), Android COW v2/v3 replace and zero operations into a sparse image (checked against AOSP's CowReader), bcachefs journal replay.
- **Speed:** the weakness sweep decodes through the Capstone view decoder (about -30% CPU on a RouterOS scan, byte-identical output).
- **Hardening:** git-pack delta resolution no longer quadratic for base-last chains; the known-stream zstd walk reads a window (a million-block frame: 66 s to 3 s); fuzz seeds for git-pack, git-pack-index, oci-image.
- **Open:** LZX delta/PA30, LZS and Courgette have no independent producer; the engine should let a whole-file ISO beat the partition table (then `real9r_isohybrid.py` can go); the MAM probe accepts windows in Raspberry Pi `start*.elf` (validate the Huffman table first); about 70 ms of engine cost per tiny extracted file (`salvage/steps.py::hits`, `unmask.xor_candidates`); AGL images still need a fast disk.
## Added in the tenth unpack round of 2026-12-18

Details per lane are in `docs/lanes/{engine10,codec10,real10,fs10,harden10}.md`.

- **Engine:** a volume that covers the whole file now beats the MBR/GPT handler that also matches it (the round 9 hybrid-ISO workaround is gone); salvage checks small files in memory and skips all-text ones (1,000 tiny members 72 s to 51 s, same tree); the 24-decode cap on small files is one counted limit per scan; a header-less LZMA guess is decoded past 16 MiB only when its first bytes hold a known format (damaged COW 17-24 s to 5 s).
- **Formats:** SZDD (COMPRESS.EXE, checked against msexpand), bzip3 (pure-Python decoder, CRC-32C checked, 4 MiB per stream), ext4 inline data and bigalloc, ext3 block-mapped journal replay, SCO bfs, F2FS lzo-rle clusters (pure-Python LZO1X-RLE), EROFS plain chunk format; named leaves `arm64-image`, `riscv-image` (spec only, no real sample), `wireless-regdb`, `uimage-empty`; GFS2, OCFS2, VxFS and HPFS volumes are named, not read.
- **Probes:** the MAM probe validates the Xpress-Huffman code-length table (Raspberry Pi `start*.elf` false positives gone).
- **Hardening:** nested ARXML packages and KCD messages were quadratic (86 s and 67 s, now about 2 s); Android COW block claims, brotli output and imgdiff rebuilt size are bounded; ext sparse sizes over max(1 GiB, 256x volume) are refused.
- **Open:** zstd `--patch-from` frames without a dictionary; 7z archives listing coders in reverse order; KWAJ, QBasic SZ and CHM (no producer); multi-device btrfs sets; ntfs non-resident symlink targets read as files; an empty 256 MiB exFAT volume takes 79 s in the generic carve and reports `exfat` twice; the `uimage` handler could open a header-only image as empty; SysV/Xenix/OMFS/AFFS/ADFS/BeFS/EFS have no handler; UDF 2.50/2.60 and XFS v4 could not be written here; LZX delta/LZS/Courgette still have no producer.
## Added in the eleventh unpack round of 2026-12-18

Details per lane are in `docs/lanes/{engine11,codec11,real11,fs11,harden11}.md`.

- **Engine:** the carve scan skips 4 KiB blocks of one repeated byte (an empty 256 MiB exFAT volume 87-119 s to 1.8 s, output identical on 69 existing fixtures) and a closed volume is not reported twice from its backup region; btrfs device sets (`eng11_btrfsset`: files of one directory grouped by superblock fsid into `<label>.btrfsset`); a named leaf is also attached to a file whose only members were carved.
- **Formats:** zstd `--patch-from` frames (named with window/size/checksum facts, opened against a reference beside the input or a sibling member when the content checksum agrees), 7z coder chains that list a filter after the compressor, CHM (ITSF directory, stored files, LZX with reset segments), ArduPilot `.apj` and `.abin` packages (length / MD5 checked), header-only U-Boot images opened empty, NTFS long non-resident symlink targets, btrfs device sets (`fs11_btrfsset`) with RAID0/1/10/1C3/1C4/5/6 mapping, ext4 bigalloc with 1 KiB blocks.
- **Hardening:** the Xpress-Huffman decoder and SZDD call the cooperative check (SZDD 34 s to 8 s on a 7 MiB file); the bzip3 probe survives a file cut in a block's model byte; cabinet LZX no longer loops forever when a match overruns its block (libmspack: error).
- **Open:** btrfs RAID0/RAID10/RAID5/6 mapping follows the kernel's rules but has no kernel-written volume yet (only RAID1 is verified; the volume carries a warning); ext4 casefold is not verified; KWAJ and QBasic SZ have no producer; CHM Intel E8 has no real sample; sets whose devices sit in different directories are not joined; UDF 2.50/2.60, SysV/Xenix, OMFS, AFFS, ADFS, BeFS, EFS have no writer here; LZX delta/LZS/Courgette still have no producer; Buildroot/Alpine/postmarketOS/Zephyr images were not found as small public prebuilts.

## Added in the twelfth unpack round of 2026-12-18

Details per lane are in `docs/lanes/{auto12,codec12,real12,speed12,harden12}.md`. There was no fs lane this round (it needs WSL/QEMU image builds that have not been approved).

- **Automotive:** CAN logs listed with per-channel and per-id tables (Vector BLF, ASC, PEAK TRC, candump; handlers `blf`, `can-asc`, `can-trc`, `candump`, checked against python-can and can-utils), PEAK Symbol files (`peak-sym`, checked against cantools), ASAM FIBEX (`fibex`, ECUs, frames, PDUs, DLT contexts; checked against canmatrix) and CANdela CDD (`cdd`, variants and diagnostic instances; checked against cantools on 3 public samples). A BLF object size is bounded by the file size (a 4 GiB field was allocated).
- **Formats:** TP-Link v1/v2 firmware headers (`tplink-fw`: kernel, rootfs, boot; header MD5 checked); LHA `-lh1-`, `-lzs-`, `-lz5-`, LArc `-lz4-` and UnLHA32 `-lhx-` members (checked against the original producers' archives in lhasa's test suite), and LHA header quirks (OS-9 level 2, directory joins, MacBinary strip); named leaves `terminfo-compiled`, `kmod-index`, `ld-so-cache`, `openpgp-keyring`, `cirrus-wmfw`, `cirrus-wmdr`, `rp2040-image`, `esp-app-image`. ARJ methods 0-4, RAR5 (all methods, 512 MB dictionaries, multi-volume, SFX) and MSZIP cabinets were re-verified against their producers without code changes.
- **Integration fixes:** a solid RAR5 archive that starts with an empty file lost every member behind it (the empty file's block carries the Huffman tables of the next one); a JFFS2 volume followed by padding and another container (the BCM4908 OpenWrt image has a UBI volume at 8 MiB) swallowed the whole file, so the UBI and its root file system were never found. The volume now ends at its last node when something other than padding follows a gap of 1 MiB or more.
- **Speed:** RouterOS 7.16.2 mipsbe scan about 35 % less CPU (113-118 s to 74 s) with identical `scan.json`, `sbom.cdx.json` and `tree.jsonl`: MIPS constants decoded once per distinct word, one YARA pass over all rule files (21 s to 1 s on 40 blobs), faster string-run patterns, anchor map and identity pre-check.
- **Hardening:** the zstd patch-from probe rebuilt a 128 MiB reference per call (200 frames took 326 s, now cached); 7z staged coders are capped at their stated sizes plus 64 bytes (a 246-byte bzip2 stream expanded to 300 MB); fuzz seeds and 47 hostile-input tests for the round-11 handlers.
- **Open:** the delta operations of `payload.bin` (`SOURCE_BSDIFF`, `BROTLI_BSDIFF`, `PUFFDIFF`) patch a base image the payload does not carry, so they need an engine hook that offers a sibling as the base; ACE, StuffIt, Compact Pro and PackIt have no producer here; LHA `-lh7-` (LHark coder), `-lh2-` and `-lh3-` stay unread; an ELF with a second ELF appended is named whole and the tail is not reported (unblob carves it); the weakness analysis (`src/firmbom/weakness`) is now the largest scan cost (about 54 s of 134 s) and the same per-word memo applies to its MIPS sweeps; ARM and AArch64 constant readers are not memoised; CHM decoding is slow (0.8 s per fuzz execution); RP2350 picobin, Nordic DFU packets and ESP `nvs.bin`/`otadata.bin` are not named; BLF with LIN/Ethernet/FlexRay objects and FIBEX from a commercial tool are not verified on a real sample; btrfs RAID0/10/5/6 and ext4 casefold stay unverified until the WSL/QEMU builds are approved.

## Added in the thirteenth unpack round of 2026-12-18

Details per lane are in `docs/lanes/{auto13,engine13,real13,speed13,harden13}.md`. There was no fs lane again (WSL/QEMU image builds are still unapproved).

- **Automotive:** BLF LIN, Ethernet, FlexRay and CAN error/overload/FD-error objects summarised per channel (`lin.txt`, `ethernet.txt`, `flexray.txt`, `events.txt`; checked against vector_blf 2.4.2); MDF 4 structure per channel group (sorted/unsorted, DT/DZ/DL/HL, unfinalized files recounted; checked against asammdf); DBC long names, empty databases and Windows-1252 text (86 of 90 public cantools files agree, the rest are cantools' own behaviour); ODX-D request and positive-response prefixes per service (checked against odxtools). RAUC 1.11 and Mender 3.9 bundles were re-checked without code changes.
- **Engine:** a container that follows an ELF, PE, DTB or DEX which states its own length is carved as a member (`salvage/trailing.py`; the first node keeps its fmt and gets `meta["trailing_container"]`); `payload.bin` SOURCE_COPY, SOURCE_BSDIFF (BSDIFF40 and BSDF2) and BROTLI_BSDIFF are applied onto a base image beside the input whose SHA-256 equals the payload's `old_partition_info` hash, and the partition is emitted only if the new hash agrees (checked against AOSP `bspatch`).
- **Named leaves and joins:** `rp2350-image`, `esp-nvs`, `esp-otadata`, `esp-ptable-file`, `blank-fill`, `tzif`, `kbd-bkeymap`, `ath10k-firmware`, `ath-board`, `amdgpu-ucode`; Nordic DFU legacy packages join each init packet to its firmware (CRC-16 checked); Qualcomm `.mdt` + `.bNN` split images are joined into one `.mbn` (the hash check of the existing handler then reads `verified`; wired into `Engine._sibling_entries` at integration).
- **Speed:** the weakness analysis decodes each distinct MIPS word once and rebuilds simulator blocks from templates: RouterOS scan about 96 s to 71 s CPU (26 %), `scan.json`, `sbom.cdx.json` and `tree.jsonl` identical to round 12.
- **Hardening:** FIBEX multiplexer graph walk (90 s to 1.5 s on 900 KB), XML nesting and size bounds for FIBEX and CDD (`extract/xmlsafe.py`), BLF objects over 16 MiB end their container, JFFS2 candidate scan cost (37 s to 0.07-1.2 s in the head probe), MDF 4 `##DL` without links and a transposed block with a huge record size.
- **Open:** DLT v2 (storage header `DLT\x02`; the only independent reader is a dlt-daemon build the permission system refused in WSL); PUFFDIFF, ZUCCHINI and LZ4DIFF payload operations; a `--base` option so a payload inside an OTA zip or a directory scan can find its base; the dm-verity hash tree of RAUC verity bundles is reported as an unknown region; ODX 2.0, compressed PDX and ODX-F encryption variants have no public sample; VLSD/SD and 4.2 DV/DI blocks of MDF 4 are not verified; two terminfo files stay `data` because salvage adds a byteswap member before the name is attached; ARM/AArch64/x86 weakness sweeps are not memoised; secure DFU (SDK 12+) stays a plain zip; the Realtek `factory_image1.bin` header has no public layout; Mach-O, `ar`, WASM and COFF have no trailing-container extent rule; a full JFFS2 walk of 16 MiB of typed candidates still costs 29 s (ended by the time limit).

## Added in the fourteenth unpack round of 2026-12-18

Details per lane are in `docs/lanes/{auto14,engine14,codec14,speed14,harden14}.md`. There was no fs lane and no real-image lane this round.

- **Automotive:** RAUC verity bundles recompute the dm-verity hash tree from the signed manifest (sha256, 4 KiB blocks, salt prepended; checked against rauc 1.11.3) and report `format_info.rauc_verity.hash_tree` (`verified` and the squashfs member ends at the data, or a stated mismatch); MDF 4 `vlsd.txt` lists variable-length channels with entry counts checked against the record count (checked against asammdf 8.8.35); ODX-D `dtcs.txt` gains the declaring DTC-DOP, bit length, level, temporary flag and text (checked against odxtools 11.8); a truncated ODX document warns.
- **Engine:** `firmbom scan IMG --base PATH` (repeatable, file or directory; also `FIRMBOM_BASE` and `Extractor(base_paths=)`) lets a `payload.bin` inside an OTA zip or a directory scan find its base image (accepted only by SHA-256 against `old_partition_info.hash`); trailing containers behind Mach-O (thin and universal), WebAssembly and COFF objects are carved, chains of up to 16 members are followed (the extent equals the file length on 54 files built with clang 18, lld, llvm-lipo and mingw); a named leaf no longer gets the byteswap transform search and a named file of at most 8 KiB no longer gets the stream search (the terminfo and "stopped after 24 decodes" noise); handler warnings no longer carry object addresses (scans of four fuzz seeds were not repeatable).
- **Codec:** about 293 producer variants (tar and pax, cpio, ar, deb, rpm, zip, 7z, lz4, zstd, lzip, xz, bzip2, gzip, compress, lzop, brotli; truncations) were scanned against GNU tar, bsdtar, pax, cpio, rpmbuild, dpkg-deb, Info-ZIP, 7-Zip and the stream tools and equal the producer's content, except two cases now fixed: a zstd file cut inside its first block is named `zstd-truncated`, and an empty `.Z` file stores its empty member.
- **Speed:** ARM, Thumb and AArch64 `section_constants` and the ARM-mode weakness sweep decode each distinct word once; Netgear R7000 (ARMv7, public) scan about 233 s to 138 s CPU (41 %) with identical `scan.json`, `sbom.cdx.json` and `tree.jsonl`; the RouterOS npk hashes are unchanged.
- **Hardening:** a bsdiff stream no longer decodes ahead of its consumer (a 337-byte bzip2 stream of 400 MiB held 821 MB), idle bsdiff entries and delta extents are bounded before any work is done, the Qualcomm split join caps gap fill (three 3 KB sets with a segment 600 MiB in cost 188 s and 1.8 GiB), KCD and XAR XML go through `xmlsafe.parse_bounded`, the JFFS2 candidate walk ends after 65,536 typed candidates in a row that fail their header, the fuzz harness uses a real store for handlers that read members back, and `bench/fuzzall/ref_run.py` gives unblob a fresh directory.
- **Open:** `xz --delta --arm64 --lzma2` chains (the handler accepts ARM64 and RISC-V filters only first in the chain); zstd frames written with `--no-dictID` and dictionaries taken from a sibling file; a legacy lz4 stream followed by a frame stream comes out as two members; PPMd in zip runs at about 17 KB/s in pure Python; `identify.py` does not name fat64 (`0xcafebabf`); the ext4 library's exception text carries an object address (stripped in the engine, the real fix belongs in the ext handler); a `Limits` field for `--base` would be cleaner than the environment variable; ARXML splits, ECUC/BSW and SOME/IP service interfaces have no independent reader here; ODX 2.0, compressed PDX, ODX-F encryption identifiers and MDF 4.2 DV/DI blocks have no public sample; RAUC `format=crypt` could not be built; DLT v2 is still open (the only independent reader needs a dlt-daemon build that the permission system refused); the Thumb weakness sweep and the block views for ARM, AArch64 and x86 are not templated; AArch64 constants were verified on random words only; PUFFDIFF and ZUCCHINI payload operations; `Simulator.step` is now the largest weakness cost.

## Added in the fifteenth unpack round of 2026-12-19

Details per lane are in `docs/lanes/{auto15,engine15,codec15,speed15,harden15}.md`. There was no fs lane and no real-image lane this round.

- **Automotive:** LDF schedule tables, sporadic/event-triggered/diagnostic frames and signal encodings (`schedules.txt`, `frames_other.txt`, `encodings.txt`); a frame written without a size is listed with the size its id range implies (`length=N (by id range)`; it was dropped before); checked against ldfparser on 13 files. ARXML CAN communication matrix (`can_frames.txt`, `can_signals.txt`: frames, signals, multiplexed and secured PDUs; octal lengths such as `013`; signal-group I-SIGNALs skipped); 7 of the 8 files cantools reads agree on every frame and signal, the eighth differs only by the Authenticator/Freshness signals cantools synthesises. Intel HEX, S-record and TI-TXT were checked on 54 generated files against bincopy and srec_cat without a code change; A2L equals pya2l on the 3 of 17 public files it parses.
- **Engine:** `Limits.base_paths` for `--base` (precedence: `base_paths=` argument, `Limits.base_paths`, then the `FIRMBOM_BASE` variable); `identify.leaf_format` names fat64 (`0xcafebabf`) as `macho-fat`; ext warnings no longer carry object addresses (`fs_a._why`); a determinism check (`tests/test_eng15_determinism.py`, also a tool: `twice|hash OUT.json WORKDIR [ROOT]`) found no nondeterministic handler in 1,324 fixtures.
- **Codec:** `xz --delta --arm64 --lzma2` chains (the ARM64/RISC-V filter may follow a Delta); zstd frames that need a dictionary are decoded with a sibling file or a dictionary member of the same directory (named id or `--no-dictID` with a content checksum; accepted only when the whole frame decodes), and a complete checksummed frame that decodes neither alone nor with a dictionary is the closed leaf `zstd-dictionary-frame`; lz4 legacy streams and frames in one file are one member (`lz4-mixed`); lzma-alone with a known size and an end marker (`lzma-known-eopm`); a zip end-record signature inside the archive comment no longer hides the real record; zip method 98 (PPMd) about 40 % faster with identical output; saved HTTP/1.x responses open to the decoded body (`http-response`: Content-Length, chunked, gzip/deflate/br/zstd stacks); WOFF2 directory read and tables written as members (`woff2`; transformed glyf/loca kept as `<tag>.transformed`, collections closed).
- **Speed:** a member-pattern lookup index (600 calls over the real signature database 3.64 s to 0.25 s), secrets-scan prefilters (23.6 s to 12.4 s under cProfile), string-scan and ARM step shortcuts; whole-scan CPU gain is small (R7000 about 4 %, RouterOS npk none) and every scan hash equals the earlier values.
- **Hardening:** zip method 98 honours the time limit (a 3 MB PPMd member ran 41 s with a 5 s limit and extracted nothing); overlapping zip entries are read once (2,000 central-directory entries over one 50 KB member made 250 MiB in 77 s); `bench/fuzzall/determinism.py` (scan twice in separate processes); bsdtar added to the differential (0 gaps on tar, cpio, rpm, deb, ar, zip).
- **Open:** PUFFDIFF and ZUCCHINI payload operations (the only producer is a C++ source build); RAR 4 (no producer); ARXML ECUC/BSW/SOME-IP deployment values, Android OTA `payload_properties`/`care_map`, TUF roles and SWUpdate variants have no independent reader or sample here; A2L has no full independent reader; xz chains with a non-Delta filter before `--arm64`; zstd frames with neither dictionary id nor checksum and frames after the first of a concatenation that need a dictionary; WOFF2 sfnt rebuild; PPMd7 (7z/RAR) has the same hot loops as the faster PPMd8; the Thumb replay loop and ARM/AArch64/x86 block views; AArch64 verified on random words only; each detector re-opens every file (about 32,000 opens, `_appended_archive` alone 9,178); DLT v2 and the fs lane still wait for the user to approve WSL/QEMU builds.