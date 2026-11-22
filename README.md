# firmbom

Software composition analysis for **embedded firmware images**: give it a flash dump, an update package or an
extracted root filesystem (Linux, Android, QNX, RTOS, AUTOSAR ECU flash, bare metal) and it writes an SBOM that
lists both the **open-source** and the **proprietary** software in it, with evidence for every entry.

```
firmbom scan firmware.bin -o out/            # CycloneDX 1.6, SPDX 2.3, JSON, HTML report, file tree
firmbom compare reference.cdx.json out/sbom.cdx.json   # recall / version accuracy against a known SBOM
firmbom formats                              # container and filesystem formats it unpacks
```

Install (Python 3.10+, pure Python, Windows/Linux/macOS):

```
pip install -e .            # pip install -e .[dev] for the tests
```

## What it does

1. **Unpack everything, recursively.** Each format has a handler (identified at offset 0, or *carved* out of
   unknown blobs by magic + strong header validation). Third-party parsers run in an isolated worker process
   with a timeout. Every byte that could not be explained is recorded as a gap, and gaps are scanned too.
   - Archives and compression: zip/apk/jar, tar, cpio, ar, gzip, zlib, bzip2, xz, lzma, zstd, lz4, lzop.
   - Filesystems: squashfs (incl. truncated images), ext2/3/4, EROFS (incl. compressed: LZ4, MicroLZMA, DEFLATE,
     Zstandard; big pclusters, tail packing, fragments), cramfs, romfs, JFFS2, UBI/UBIFS, FAT,
     ISO 9660, YAFFS2, QNX6, QNX IFS (plain, zlib, LZO, UCL).
   - Partitions and boot: MBR, GPT, Android sparse/boot/vendor_boot/super/OTA payload, U-Boot uImage, FIT,
     TRX, Linux bzImage, Intel HEX, Motorola S-record, UEFI firmware volumes (FFS files and sections, LZMA,
     EFI/Tiano compression, nested volumes).
   - A/B copies are deduplicated by content hash; limits on depth, size, entries, time and compression ratio
     keep hostile inputs bounded.
2. **Collect facts and sightings** (`src/firmbom/analyze`):
   - package databases: opkg, dpkg, apk, rpm, language ecosystems; OS release files, Android build props;
   - binary metadata: ELF (`DT_NEEDED`, soname, build-id, `.note.package`, kernel `.modinfo`, QNX `QNX_info`),
     Go build info, Rust `cargo auditable`, PE version resources, Mach-O, ESP-IDF app descriptors;
   - a signature data pack (`data/signatures.json`, ~450 entries) for open-source and commercial libraries,
     daemons, userland tools, runtimes, RTOSes, vendor SDKs, AUTOSAR and automotive middleware, toolchains and
     boot firmware. An entry can identify its component by
     - version strings (`patterns`), or a version split over adjacent strings (`near_patterns`, e.g. GNU tools,
       which assemble their `--version` banner at run time);
     - release keys mapped through a table (`version_keys`: SQLite's source-id check-in hash -> 3.24.0);
     - presence markers (distinctive identifiers and messages; imported symbol names never count);
     - the API a library *defines* (`exports`), or a regex over defined symbol names (`export_pattern`: ICU's
       versioned names `ucol_open_58`, C++ namespaces `_ZN7log4cxx...`); this finds statically linked
       copies in unstripped binaries and stripped shared libraries that print no version.
     Every entry carries positive/negative self-test samples that the test suite runs.
   - the Linux kernel's build configuration (IKCONFIG or a config file): option counts, config hash and the
     state of security-relevant options, attached to the kernel component;
   - cryptographic material: X.509 certificates (subject, issuer, validity, key, signature hash, weak
     parameters) and private keys (type, size, encrypted or not; key material is never written), reported as
     CycloneDX `cryptographic-asset` components. Large CA bundles are one asset;
   - secure boot: Android Verified Boot `vbmeta` (algorithm, rollback index, disabled verification, signing key
     hash), FIT image signatures and U-Boot verification keys;
   - per-binary hardening (NX, PIE, RELRO, stack canary, FORTIFY, TEXTREL) summarised per component;
   - licence texts shipped in the image (`/usr/share/licenses/<pkg>/`, Debian `copyright`) matched to SPDX ids;
   - UEFI modules: EDK II code recognised by its package paths, BIOS-vendor packages (AMI, Insyde, Phoenix), and
     every other module listed with its FFS GUID, UI name and version.
3. **Compose** (`src/firmbom/compose`): package-database entries own their files; signature sightings merge into
   the owning package or become *embedded* components (statically linked copies) with a `contains` relation;
   every executable that nothing claims is still listed — grouped by vendor directory, soname or file, with
   copyright holders and licence texts deciding proprietary vs open-source vs unknown — so proprietary code is
   never silently dropped. ELF `DT_NEEDED` becomes the dependency graph; CPEs use the upstream version.
4. **Write** CycloneDX 1.6 (with `evidence.identity` and occurrences), SPDX 2.3, a JSON dump, a self-contained
   HTML report and `tree.jsonl` (every extracted file and the component that owns it). The scan summary reports
   coverage: executables identified, grouped-but-unidentified, unexplained bytes, containers not extracted.

## Design rules

See [docs/DESIGN.md](docs/DESIGN.md). In short: never crash on input, never write outside the work directory,
evidence for every claim, and generic code per *format* or *metadata kind* — knowledge about specific products
lives in the data files, not in code.

## Limits

- Some proprietary container formats (encrypted or vendor-signed update packages) and Brotli-compressed UEFI
  sections are not decoded; they are listed as unextracted with the reason.
- Bare-metal and RTOS images without symbols are identified by strings and markers only; a component whose code
  carries no identifying text is reported as an unidentified group, not guessed.
- Versions come from what the binary says; a distribution's package revision is kept as the component version
  and the upstream version is used for the CPE.
