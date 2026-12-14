# What firmbom detects

The detection engine (`src/firmbom/analyze`) and the labeler (`src/firmbom/compose`), and what they read.

*Moved from the README on 2026-12-13; the README links here.*

## Facts and sightings

**Collect facts and sightings** (`src/firmbom/analyze`):
   - package databases: opkg, dpkg, apk, rpm, pacman, Portage, snap, Nix/Guix stores, vcpkg, Conan, conda; shipped
     `.rpm`/`.deb`/`.ipk` package files (repositories, staged installs) with the payload they own; declared
     dependencies become graph edges and shipped files are checked against the database digests (modified
     files and config files are reported); OS release files, Android build props and NOTICE files; OCI and
     `docker save` container images; Erlang/OTP applications; SWUpdate/RAUC/Mender/fwup update bundles;
     QNAP QPKG and Synology DSM packages (installed and shipped `.spk`); ROS/ROS 2 `package.xml` install trees;
     CMake package version files; Flatpak apps and runtimes, AppStream metainfo and OSTree deployments; SBOMs
     shipped as SPDX tag-value or CycloneDX XML;
   - language ecosystems: Python dist-info/egg-info, npm `package.json` and `package-lock.json`, Maven
     `pom.properties` and jar manifests (version from the jar name as a last resort), Ruby gemspecs, PHP Composer,
     .NET `deps.json`, LuaRocks, ISO/IEC 19770-2 SWID tags, and pkg-config modules on images without a package
     database;
   - dependency lockfiles (declared, not installed): Cargo.lock, poetry.lock, Pipfile.lock, yarn.lock, pnpm-lock.yaml,
     composer.lock, Gemfile.lock and Go's `vendor/modules.txt`, merging with the same package found installed;
   - front-end libraries bundled into JS/CSS: by licence banner, by a versioned file name (`jquery-1.8.3.min.js`) or
     by the release constant the library defines (`data/js_libs.json`, ~20 libraries);
   - binary metadata: ELF (`DT_NEEDED`, soname, build-id, `.note.package`, `.note.android.ident` NDK release,
     kernel `.modinfo`, QNX `QNX_info`),
     Go build info, Rust `cargo auditable`, PE version resources and Authenticode signers, .NET assembly
     identities, Qt plugin metadata, Mach-O, ESP-IDF app descriptors;
   - source paths compiled into binaries (`__FILE__`, panic locations, debug info): Yocto
     `/usr/src/debug/<recipe>/<version>/` and `tmp/work/...`, Buildroot `output/build/<pkg>-<version>/`, OpenWrt
     `build_dir/target-*/<pkg>-<version>/`, and Cargo `registry/src/<registry>/<crate>-<version>/`. A binary whose
     only recipe is R is given to the installed packages built from R (package-database `Source`), which makes
     package databases without file lists attribute their binaries; other recipes in a file are statically
     linked components. Compiler runtime and C start-file paths are ignored;
   - Intel ME/CSME/TXE/SPS firmware versions from `$MN2` manifests in SPI flash images, with partition names;
   - linker map files (GNU ld, armlink, TI, IAR ILINK, Green Hills): every static library linked into the image,
     with the toolchain runtimes that leave no strings (newlib/newlib-nano, libgcc and libstdc++ with the GCC
     version, Arm Compiler libraries, IAR DLIB, TI RTS);
   - AUTOSAR Classic: the BSW modules an unstripped ECU image integrates (module ids from their standardised
     API symbols) and the OSEK/AUTOSAR OS API;
   - ASAM A2L descriptions (ECU software build, with the image carrying its EPK), AUTOSAR ARXML implementation
     descriptions (BSW/SWC module inventory with versions), and ODX-F flash sessions (data blocks, start addresses,
     identifications, encrypted/compressed payloads);
   - raw (headerless) images: the CPU from the structure it reads at reset — Cortex-M vector tables (ARMv6-M or
     v7-M, reset handler, IRQ count, load address), A32 exception vectors, AURIX TriCore boot mode headers,
     MPC55xx/56xx RCHW;
   - VxWorks images: WIND kernel version, network stack (IPnet as a component), network services and the WDB
     debug agent (findings for WDB and clear-text login services);
   - a signature data pack (`data/signatures.json`) for open-source and commercial libraries,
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
     hash), FIT image signatures and U-Boot verification keys, MCUboot signatures, VBF signatures, and SoC
     boot-ROM headers (NXP HAB/AHAB, Xilinx boot header encryption, Allwinner eGON/TOC0, STM32MP, Rockchip,
     TI K3 boot certificates);
   - per-binary hardening (NX, PIE, RELRO, stack canary, FORTIFY, TEXTREL, CET-IBT/SHSTK, BTI/PAC, insecure
     RPATH/RUNPATH) summarised per component;
   - licence texts shipped in the image (`/usr/share/licenses/<pkg>/`, Debian `copyright`) matched to SPDX ids;
   - UEFI modules: EDK II code recognised by its package paths (PE and TE images), BIOS-vendor packages (AMI,
     Insyde, Phoenix), and every other module listed with its FFS GUID, UI name and version;
   - APK signing (v1/v2/v3/v3.1 signer certificates; AOSP sample keys are findings), Linux kernel module
     signatures, U-Boot environment blocks, USB DFU suffixes;
   - iOS apps and frameworks: `Info.plist` (XML or binary) of `.app`, `.appex` and `.framework` bundles, with
     FairPlay-encrypted executables flagged (LC_ENCRYPTION_INFO);
   - BusyBox applet inventory (the links to the busybox binary), so applet-specific CVEs can be triaged;
   - device firmware blobs under the firmware load paths, grouped per device directory or image; Wi-Fi,
     Bluetooth and GPU firmware versions read from the loader formats (ath10k/ath11k/ath12k, iwlwifi, Realtek
     Bluetooth, MediaTek connac, Intel GuC/HuC), nested in the package that ships them.

## Composition and output

3. **Compose** (`src/firmbom/compose`): package-database entries own their files; signature sightings merge into
   the owning package or become *embedded* components (statically linked copies) with a `contains` relation;
   every executable that nothing claims is still listed — grouped by vendor directory, the project build tree its
   source paths name, soname or file, with
   copyright holders, licence texts and code-signing publishers deciding proprietary vs open-source vs unknown —
   so proprietary code is never silently dropped. ELF `DT_NEEDED` becomes the dependency graph (libraries a
   component needs that the image does not ship are listed); CPEs use the upstream version. Licences are marked
   declared (package metadata) or concluded (inferred from the identity).
4. **Write** CycloneDX 1.6 (with `evidence.identity` and occurrences), SPDX 2.3, a JSON dump, a self-contained
   HTML report and `tree.jsonl` (every extracted file and the component that owns it). The scan summary reports
   coverage: executables identified, grouped-but-unidentified, unexplained bytes, containers not extracted.
