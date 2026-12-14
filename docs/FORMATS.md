# Formats firmbom unpacks

The extractor (`src/firmbom/extract`) and what it opens. `firmbom formats` prints the registered handlers.

*Moved from the README on 2026-12-13; the README links here.*

## Unpacking

**Unpack everything, recursively.** Each format has a handler (identified at offset 0, or *carved* out of
   unknown blobs by magic + strong header validation). Third-party parsers run in an isolated worker process
   with a timeout. Every byte that could not be explained is recorded as a gap, and gaps are scanned too.
   - Archives and compression: zip/apk/jar, tar, cpio, ar, gzip, zlib, bzip2, xz, lzma, zstd, lz4, lzop,
     RAR (1.5-4.x and RAR5, own pure-Python decoder: LZ + the standard filters, solid and multi-volume sets,
     SFX; PPMd, RAR 1.x and encrypted entries are reported), Unix compress (.Z), Snappy (framed), LZH/LHA, ARJ;
     Pack200, UPX-packed executables and dump(8) volumes are recognised and reported.
   - Installers (never run): MSI/MSM/MSP (OLE compound file, File/Component/Directory tables, embedded cabs with
     members at their install paths, product identity), NSIS (deflate/bzip2/LZMA, solid and not, file names from the
     script), Inno Setup 5.x/6.x, WiX Burn bundles, self-extracting archives in a PE overlay (7z, rar, zip, cab, xz,
     gz, bz2), makeself and other shell-script installers, VMware VIB (descriptor.xml); InstallShield cabinets and
     InstallAnywhere/install4j/BitRock markers are recognised and reported.
   - Filesystems: squashfs (incl. truncated images), ext2/3/4, EROFS (incl. compressed: LZ4, MicroLZMA, DEFLATE,
     Zstandard; big pclusters, tail packing, fragments), cramfs, romfs, JFFS2, UBI/UBIFS, FAT, exFAT, NTFS (incl.
     LZNT1-compressed and sparse files), ISO 9660, UDF 1.02-2.60 (incl. bridge discs and the metadata partition),
     HFS+/HFSX (incl. decmpfs zlib/LZVN/LZFSE compression), APFS (unencrypted volumes), YAFFS2, QNX6, QNX IFS
     (plain, zlib, LZO, UCL), LittleFS v2, WIM (stored and XPRESS; LZX unverified, LZMS reported), 7z, asar,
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
     Flutter Dart packages and engine, React Native Hermes version; compact DEX is reported) and iOS IPA / `.app`
     (Info.plist of the app, extensions and frameworks, Mach-O and entitlements, `embedded.mobileprovision`,
     statically linked CocoaPods/SwiftPM libraries by Swift module and ObjC class names). FairPlay-encrypted
     binaries are flagged, not decrypted. Measured by `bench/mobile` (9 open-source apps).
   - A/B copies are deduplicated by content hash; limits on depth, size, entries, time and compression ratio
     keep hostile inputs bounded.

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
