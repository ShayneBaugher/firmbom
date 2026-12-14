# firmbom

Software composition analysis for **embedded firmware images**: give it a flash dump, an update package or an
extracted root filesystem (Linux, Android, QNX, RTOS, AUTOSAR ECU flash, bare metal) and it writes an SBOM that
lists both the **open-source** and the **proprietary** software in it, with evidence for every entry.

```
firmbom scan firmware.bin -o out/            # CycloneDX 1.6, SPDX 2.3, JSON, HTML report, file tree
firmbom compare reference.cdx.json out/sbom.cdx.json   # recall / version accuracy against a known SBOM
firmbom formats                              # container and filesystem formats it unpacks
```

Install (Python 3.10+, Windows/Linux/macOS). firmbom itself is Python; a few dependencies are native extensions
(Capstone, yara-python, pyahocorasick) that install from prebuilt wheels on the common platforms and need a C
toolchain where no wheel exists:

```
pip install -e .            # pip install -e .[dev] for the tests
```

Scan a whole vendor release with the same command, including a ZIP or tarball that contains folders
and several firmware images. firmbom opens supported payloads recursively using content signatures.
The HTML report and the `images` array in `scan.json` show the container paths, reuse, extraction status
and associated component references. When the bundle contains independent filesystems with OS or
package-manager metadata, their inventories carry distinct image paths. `tree.jsonl` lists the full
virtual tree with file hashes and ownership. Directory scans exclude the work and output paths.

## What it does

1. **Unpack everything, recursively.** Each format has a handler (identified at offset 0, or *carved* out of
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
2. **Collect facts and sightings** (`src/firmbom/analyze`):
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

## Design rules

See [docs/DESIGN.md](docs/DESIGN.md). In short: never crash on input, never write outside the work directory,
evidence for every claim, and generic code per *format* or *metadata kind* — knowledge about specific products
lives in the data files, not in code.

## Known-file database

Many binaries state no release of their own: nothing inside libX11 or libpam says which version it is. A
package database does, for the exact bytes it installed, and so does a package file for its payload.
`firmbom kb build` learns those pairs from images that have their package database, or from a directory of
package files (an apt cache, one pool directory); `scan --known-files` gives the same identity to the same bytes in an image
that has none (a product image stripped of `/var/lib/dpkg`, a library copied out of its distribution):

```
firmbom kb build base-image.tar -o known-files.json        # sha256 of each package-owned binary -> package, version
firmbom kb build another.img -o known-files.json --append
firmbom kb build /var/cache/apt/archives -o known-files.json --append   # package files
firmbom scan product.img --known-files known-files.json
```

A directory holding only `.deb`/`.ipk` files is read directly, package by package; any other input (an image,
a tree with subdirectories, `.rpm` files) is scanned like a firmware image, which is much slower.

The match is on content alone, so it is exact or absent: a rebuilt or patched binary has another hash and is
left to the other detectors. Programs, libraries and scripts (with interpreted modules) are recorded; data and
configuration are not. Content that several packages or releases install is kept with all its candidates and
resolved per file: by the name the file is installed under, then by the file's modification time (each
package build stamps its files with its own release date, which tar archives and extracted trees keep; such
components carry `firmbom:release_basis`), then by the release at which the same source package is identified
exactly elsewhere in the image. When the tree keeps build stamps (many distinct file times over more than a
day) and none of a component's files carries the stamp of the release its bytes name, the files come from a
build the database does not record: the package is named without a version and `firmbom:recorded_versions`
lists what the database knows. A package known by hash owns exactly the files recorded for it; it never takes
unlisted binaries of the same name, or their versions. When the bytes in the image exist unchanged in several
releases and nothing else in the image decides, the component is named without a version and
`firmbom:possible_versions` lists every candidate (the list is never shortened; the matcher abstains on long
lists); no release is guessed. A component's evidence names the database key that matched each file
(`firmbom:known_file_keys`: `sha256` for content, `build-id` for an ELF build ID, `link` for a symlink a package
installs) and, apart from it, the file's measured hash. The database is plain JSON (`firmbom-known-files/1`).

### Packs

A JSON database is loaded whole; a distribution suite is tens of megabytes of it. `firmbom kb convert` writes the
same records to an indexed SQLite pack (`.kb`, `firmbom-kb/2`), about a quarter of the size, and a scan asks a pack
only for the hashes, build IDs and symlinks of the image in front of it. `--known-files` takes JSON databases and
packs in any mix; the answers are the same either way (the test suite runs every known-file test through a pack).

```
firmbom kb convert debian12.json ubuntu2404.json -o distro.kb
firmbom kb info distro.kb
firmbom scan product.img --known-files distro.kb more.json
```

Packs are distributed with a pack set (`firmbom-packset/1`: name, path or URL, SHA-256, size, kind, distribution and,
for `.kb` packs, row and package counts), optionally signed with an Ed25519 key (`<manifest>.sig`). `kb pull` installs
them into the pack store, which a scan uses by default: every pack is fetched and checked for size, SHA-256 and kind
before any is installed; with `--pubkey` the manifest's signature must verify first. `kb pull --update` reads the same
pack set again and fetches only packs whose hash changed. `kb pull` also reads the older `firmbom-kb-manifest/1`.

```
python tools/make_packset.py packs/ -o packs/packset.json --sign-key kb-signing.pem
firmbom kb pull https://example.org/firmbom-kb/packset.json --pubkey kb-signing.pub
firmbom kb verify                                          # rehash the store
firmbom kb pull --update --pubkey kb-signing.pub           # later: new and changed packs only
```

`kb fetch`, `kb update` and `kb verify-manifest` (a plain directory instead of the store) still work for this release
and print a notice. Each component a pack names carries `firmbom:kb_pack` (the pack's file name and build time).
See `docs/KNOWLEDGE_PACKS.md` for the pack kinds, how a scan chooses packs and how to build your own.

Feature fingerprints have the same split. The bundled fingerprint pack is JSON and loaded whole; `firmbom kb
fp-convert` writes it (or a larger one from `tools/build_fingerprints.py`) as a SQLite database (`firmbom-fp/2`) that
a scan queries per binary. `scan --fingerprint-pack FILE` (or `FIRMBOM_FP_PACK`) uses it instead of the bundled pack;
the matcher's answers are the same from either form.

```
firmbom kb fp-convert big-pack.json.xz -o projects.fp
firmbom scan product.img --fingerprint-pack projects.fp
```

### Build IDs

Most ELF files carry a GNU build ID, a hash the linker writes over the code, and distributions index their
debug symbols by it. That identifies a binary whose bytes were never seen (stripped differently, or from a
release no local package file covers) and whose code states no release. The database also records build IDs:

```
firmbom kb build Packages.xz -o ids.json --namespace ubuntu   # a ddebs index: every dbgsym's Build-Ids field
firmbom kb build dbg-packages/ -o ids.json --append            # -dbg packages: their .build-id/xx/....debug paths
firmbom scan product.img --known-files ids.json
```

Where the indexes are: Ubuntu publishes `ddebs.ubuntu.com/dists/<suite>[-updates|-proposed]/<component>/debug/
binary-<arch>/Packages.xz` (its security pocket has no debug index); Debian publishes
`deb.debian.org/debian-debug/dists/<suite>-debug/main/binary-<arch>/Packages.xz`, `<suite>-proposed-updates-debug`
for stable point releases, and `deb.debian.org/debian-security-debug/dists/<suite>-security-debug/...`. The
`-dbg` packages (glibc, binutils, python, krb5, db) sit in the main archive of both, not in the debug indexes.
On a Debian trixie image without its package database (360 packages that ship ELF files), these sources plus
`debuginfod.debian.net` identify every package with its release; on Ubuntu noble (435), the same.

Package files read by `kb build` add the build IDs of their own ELF files too. A `-dbgsym` package names its
binary package; a hand-made `-dbg` package that covers several of its source's packages (`libkrb5-dbg`) names
the source package. `--namespace` stamps the distribution (the purl namespace) on entries that lack one.

`scan --debuginfod https://debuginfod.ubuntu.com [--debuginfod-cache FILE]` asks a distribution's debuginfod
server instead: it answers a build ID with the package archive the debug file comes from, which names the
binary package and its exact release (without the epoch, which archive file names leave out; files a
known-file database already names are not asked about). Only response headers are read. **This sends the
image's build IDs to the server**: use it for public distribution builds only, never for confidential firmware.

## Vulnerabilities

`firmbom` matches the SBOM against a local vulnerability database, offline:

```
firmbom vulndb update vdb/                      # download NVD, OSV, CISA KEV, EPSS (public feeds only)
                                                # into vdb/feeds and build vdb/vulndb.sqlite (or: fetch, build)
firmbom scan firmware.bin -o out/ --vulndb vdb/vulndb.sqlite
firmbom vulns out/scan.json --vulndb vdb/vulndb.sqlite --cyclonedx vex.cdx.json   # an existing SBOM (or CycloneDX)
firmbom vulns out/scan.json --vulndb vdb/new.sqlite --since prev/findings.json --changes-out changes.json
```

`firmbom vulns`, `licenses` and `diff` also take CycloneDX and SPDX 2 JSON documents other tools wrote (a
supplier's SBOM, a container scanner's).

- Distribution packages use the release's security tracker and its version ordering. Debian and Ubuntu use
  the source package and source version. Alpine uses the origin package and full revision. RPM trackers can
  list either the installed binary package or its source package. Firmbom checks the coordinates present in
  the feed. The component version and purl version describe the installed package. A finding's `version`
  is the version looked up in the advisory. `affected_versions` maps component references to installed
  versions where they differ, and supplies the corresponding CycloneDX `affects` versions.
- `firmbom:source_package` contains the source name. `firmbom:source_version` contains an independently recorded
  source version, including the release for RPM. The RPM source filename is preserved in `firmbom:rpm_sourcerpm`.
  A supplier purl can provide `upstream=name@version`. When the SBOM has no operating-system entry, it can
  identify the distribution release with a purl qualifier such as `distro=debian-12` or with `--distro`.
  The summary's `matched_osv` counts selected lookups. `osv_package_covered` and `osv_no_package_entry` show
  whether the exact package coordinate had a row in the selected ecosystem. A missing row leaves coverage unknown.
- An image without a package database still keeps Debian's `/usr/share/doc/<pkg>/changelog.Debian.gz`: its first
  entry gives the source package and exact package version of the binaries it belongs to, which makes them
  distribution packages for this lookup.
- Language packages are looked up in their ecosystem's OSV advisories. Explicit affected versions are combined
  with ranges. SemVer ranges use SemVer precedence, and PyPI ecosystem ranges use PEP 440. Unsupported range
  comparisons appear in `indeterminate_ranges` with the advisory ID and component references. Rebuild older
  vulnerability databases to recover explicit versions previously omitted from mixed OSV records.
- Everything else with a CPE and a version (binaries identified by their own strings, OpenWrt/Yocto/Buildroot
  packages, kernels, RTOSes, boot firmware) is matched against the NVD's CPE criteria and version ranges with the
  upstream version. An unspecified CPE version can use a validated component release for an upstream identity.
  Conflicting version evidence appears in `version_issues`. NVD precedence applies to comparable criteria for
  the same product, including reviewed aliases, and an established platform scope. A positive CVE List V5
  claim outside that coverage is reported with its CNA or CISA ADP source. When scoped NVD criteria disagree
  with a positive CVE List V5 claim, the `cve5_disagreements_unreported` array records the unknown assessment
  with the advisory ID, component references and claims behind the summary count of the same name.
- One vulnerable code base is one finding: a kernel's CVEs are reported on the kernel, with its module packages
  listed under `affects`, not repeated per module.
- A component without a version is not matched: its exposure is unknown, not none. The summary counts them.
- Kernel configuration VEX: when the image carries its kernel configuration (`CONFIG_IKCONFIG` inside the
  kernel or `configs.ko`, `/boot/config-*`, a `.config`), kernel CVEs whose code that configuration does not build
  are marked `not_affected` (justification `code_not_present`) with the reason, for example
  `net/bluetooth/hci_core.c: built only with CONFIG_BT, which the kernel configuration leaves off`. The Linux
  kernel CNA names the source files each fix touches; which options build each file comes from the kernel's
  Kbuild Makefiles (a map of twelve kernel series, 3.10 to 6.12, shipped with firmbom; `firmbom vulndb
  kernel-gates linux-*.tar.xz` regenerates it). A CVE is marked only when every compiled file it names is left
  out; conditionals in the Makefiles are ignored, which can only keep a finding, never drop one. Code for another
  architecture (`arch/x86/...` on an ARM kernel) is not present either. `firmbom vulns --kernel-config FILE`
  applies a configuration to an SBOM from elsewhere.

Triage carries over and gates builds:

```
firmbom scan fw-1.1.bin -o out/ --vulndb vulndb.sqlite --vex reviewed-1.0.cdx.json --fail-on high --fail-on-kev
```

`--vex` applies decisions from CycloneDX to explicit affected component references and supplied
versions. Each decision applies to the matching reference, including when an advisory affects
several packages. A statement that would suppress a finding (`not_affected`, `false_positive`, `resolved`) must
name the build it was made for: what each format must match is

| Format | Must match | Hashes |
|---|---|---|
| CycloneDX VEX | the vulnerability, the `affects` reference, and a version (`affects[].versions`, else the reference's purl version) | compared when the statement's component names them |
| OpenVEX | the vulnerability, the product's package URL and its version | compared when the product names them |
| CSAF | the vulnerability, the product's purl and version | compared when the product names them |
| Yocto `cve-summary.json` | the recipe name and version (a `-rN` revision is accepted) | — |

A bare reference with neither a version nor a package URL is not tied to a build and does not suppress; it is
listed as not carried over with the reason, like any mismatch. `--fail-on` and `--fail-on-kev` exit with status 3 when an affected finding meets
the policy. A scan using these options or `--vex` requires `--vulndb`. The `vulns` and `licenses`
commands accept firmbom scan JSON, CycloneDX JSON and SPDX 2 JSON.

A CVE the NVD has not analysed yet is matched through the CNA's own CPEs and version ranges (`affected` data in the
feed); NVD criteria for another runtime (`target_sw` node.js, windows, ...) are not matched against native code. A
Yocto build's `cve-summary.json` (cve-check) is accepted by `--vex`: CVEs its recipes patch (backports) are resolved;
an `Ignored` CVE takes the justification its reason states (`not-applicable-config`: requires configuration,
`not-applicable-platform`: requires environment, `cpe-incorrect`: not affected, `fixed-version`,
`backported-patch`, `cpe-stable-backport`: resolved), and an ignore reason firmbom does not know stays in triage. On Alpine, CVEs the secdb never mentions are looked up in the NVD at the upstream
version and the ones it states stay with the tracker. `--fail-on-unrated` also fails the gate on findings with no
severity (advisories the NVD has not scored).

Continuous monitoring: `firmbom vulns SBOM --vulndb NEW --since FILE` re-matches a stored SBOM against a newer
database and reports only what changed since an earlier run. `FILE` is a `firmbom vulns -o` findings file or a
scan.json. Findings are keyed by vulnerability id, component name and version; the report lists `new` findings,
`resolved` ones, and `changed` ones with the old and new value of each field that moved (severity, CVSS score,
KEV, EPSS, VEX status, fixed release, and for a finding on several installed copies `copies` and `active_copies`:
a new unsuppressed copy of a known finding is a change to act on). Unchanged findings are counted only. `--changes-out FILE` writes the report
as sorted JSON that is byte-identical for identical inputs, and records the database identity of both runs. One
SBOM per call. `--since` exits with status 5 when a new or changed finding is not marked not affected (a failed
`--fail-on` policy still exits 3).

VEX documents are also written as OpenVEX 0.2.0 and CSAF 2.0 (`scan -f openvex csaf`, or `vulns -f openvex|csaf
--vex-out FILE`). `--vex` and `--previous` accept any of the three formats (CycloneDX VEX, OpenVEX, CSAF). A
decision applies only when the vulnerability, the product's package URL and its version match, and when the
statement names hashes, the component's hashes agree; otherwise it is listed as not carried over with the reason.
`--previous` continues an earlier document's revision: the version rises only when a statement changed.

Status of a finding without a triage decision, the same in all three formats:

- a version is established and inside the advisory's range: `affected`, with `Update to <fixed>` or
  `No fixed version is known; assess exposure`;
- no version is established (candidate releases from fingerprints, or none): `under_investigation` (CycloneDX
  `in_triage`), with the reason, for example `matched on candidate versions 1.2, 1.3; release not determined`.
  Its range says nothing about exposure, so no status is claimed.

Findings carry the CVSS rating, CWEs, advisory identifiers, CISA KEV status and EPSS score when available.
In JSON, `fixed` and `fixed_in` give the fix version. `fix_basis` is `published` for a release stated by a
source, such as an OSV `fixed` event or a distro tracker's fixed version. `fix_basis` is `range_end` when the
version comes from an exclusive affected-range boundary, such as NVD's `versionEndExcluding`. Findings also
carry this inferred boundary in `range_end`. NVD and CVE List V5 findings with published fixes retain
`fixed_evidence: "published"` for compatibility. CycloneDX recommendations, OpenVEX actions, and CSAF
vendor fixes describe the basis of an inferred version. CycloneDX also writes `firmbom:vuln:range_end`,
and CSV includes the version in its existing `fixed` and `fixed_in` columns.
Remediation prefers upgrade targets on the current branch. The `clears` count reflects a fresh evaluation of
the package or product's relevant claims at that target. An affected or indeterminate claim prevents clearance.
`without_fix` counts open advisories with neither a fix version nor an upper bound on the affected range.
A finding can have an upper bound (`has_upper_bound: true`) without identifying a usable upgrade version.
NVD files many projects under several vendor names
(`json-c` and `json-c_project`, `kernel:util-linux`, `samba:ppp`); a reviewed list of those
(`data/cpe_vendor_aliases.json`) is matched as one project.
The database is a single SQLite file (`firmbom-vulndb/1`); building it from all feeds takes about ten minutes.

## Licence compliance

```
firmbom licenses out/scan.json --json licenses.json --notices THIRD-PARTY-NOTICES.md
```

Each component's declared licences become one SPDX expression and a category: permissive, weak copyleft (LGPL,
MPL, EPL; GPL with a linking exception), strong copyleft (GPL), network copyleft (AGPL), proprietary or unknown.
`OR` lets the distributor choose the least demanding licence, `AND` adds them up. The analysis lists the
obligations per category, flags GPL-3.0-family code (installation information for user products), Apache-2.0
NOTICE files and advertising clauses, and reports potential conflicts along the dependency graph: proprietary code
depending on a GPL library, GPL-2.0-only code depending on an Apache-2.0, (L)GPL-3.0 or OpenSSL-licensed library.
The scan writes the same analysis to `scan.json` (`license_compliance`) and the HTML report; `--notices` writes
an attribution file of the open-source components.

A licence policy for CI: `--fail-on-category network-copyleft unknown` and `--deny "GPL-3.0*" "AGPL-*"` exit with
status 3 and list the components that break it. A denied licence counts only when the expression cannot avoid it
(`MIT OR GPL-3.0-only` passes), and a licence with a runtime or linking exception (libgcc's
`GPL-3.0-or-later WITH GCC-exception-3.1`) matches only a pattern that names an exception (`"GPL-3.0* WITH *"`).

## SBOM quality

```
firmbom quality out/sbom.cdx.json --json quality.json --min-score 90
```

Scores a CycloneDX or SPDX JSON document, firmbom's or one a supplier delivered, against the NTIA minimum
elements: supplier, name, version, a unique identifier (purl, CPE or SWID) and dependency relationships per
component, author and timestamp per document. It prints the coverage of each element (plus licence and hash,
beyond the minimum), the components missing them, and whether the document meets the minimum; `--min-score`
exits with status 3 below the given score (the mean coverage of the five component elements).

## Binary hardening

Every ELF program and library is checked for exploit mitigations (checksec semantics: NX, PIE, RELRO, stack
canary, FORTIFY, TEXTREL, insecure RPATH; CET/BTI/PAC where the architecture has them). Components carry their
counts (`firmbom:binary_hardening`); `scan.json` (`hardening`) and the report give the image totals for programs
and libraries and list the programs missing mitigations with their component. ELF files of an architecture with
fewer than a tenth as many binaries as the image's main one (a GPU or DSP firmware) are left out by that frequency
rule alone; `hardening.excluded_architectures` names each architecture left out and how many files it had, so a
minority user-space ABI left out with them is visible. The `--require-hardening` gate counts every binary, not
only the listed examples.

## Accounts and credentials

Each root filesystem's `/etc/passwd` and `/etc/shadow` are read, together with any SSH `authorized_keys` files.
`scan.json` (`credentials`) and the report list:

- login accounts with an empty password;
- passwords preset in the image, with their hash scheme (DES and MD5 crypt are reported as weak);
- additional UID-0 accounts;
- preset SSH keys.

Hashes and keys are never output: an account shows only its hash scheme, and a key only its type and SHA-256
fingerprint. Certificates and private keys found anywhere in the image are reported as `cryptographic-asset`
components, with weak signatures, short keys and unencrypted private keys flagged.

## Release diff

```
firmbom diff out-1.0/scan.json out-1.1/scan.json --markdown changes.md --json changes.json
```

Lists the components a release added, removed, upgraded and downgraded (a component is its package type and
name across releases), and compares vulnerability results when both inputs include assessments. Distribution
versions use their package manager's ordering. A version change across different schemes is listed as `changed`.
Findings that disappear
without evidence of removal or an applicable fixed version are listed as no longer reported.
A finding counts as fixed only between two complete scans assessed with the same vulnerability database
(`summary.comparable`); a partial scan's missing findings may be lost visibility, not fixes. A finding whose
component left the image is listed apart (`vulnerabilities_removed_with_component`): removal, not remediation.
CycloneDX documents with a `vulnerabilities` list work as inputs too.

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

## Measuring accuracy

```
firmbom compare reference.cdx.json out/sbom.cdx.json --min-recall 0.9 --min-precision 0.8 --min-version-exact 0.9
```

`compare` reports two views. The lenient one (`recall`, `version_accuracy_of_found`) lets one of our components
answer several reference rows and counts a version prefix as agreement. The strict one is a one-to-one assignment,
best pairs first: `recall_strict`, `precision` (every component of ours that no reference row claims counts against
it), `f1`, the exact and the prefix share of versions, and whether CPE vendor:product and purl names agree with the
reference. The `--min-*` options exit with status 3 below a floor, for CI. A package database's own SBOM measures
parsing, not detection: use a reference whose truth is independent of what the scan reads (a package list for an
image whose database was removed, a build manifest, a hand-assessed set).

`--partition tune|heldout` scores a stable hash split of the component names: tune signatures and rules against the
four fifths, and check the held-out fifth to see whether a gain carries over to names nobody looked at.

A scan states what it could not look at: `scan.json` has `completeness` (containers not extracted, carved containers
that failed to unpack, limits hit, UPX-packed executables, unexplained bytes and how many of them look encrypted or
compressed) and `carve_failures`, and the command prints an `incomplete:` line. Components inside those containers are not in the SBOM.

## Limits

- Some proprietary container formats (encrypted or vendor-signed update packages), RAR PPMd and RAR 1.x data
  (decoded only through an `unrar`/`7z` on PATH), UPX unpacking, 7z BCJ2, Inno Setup's x86 call filter, and
  compact DEX are not decoded; they are listed as unextracted with the reason.
- Bare-metal and RTOS images without symbols are identified by strings and markers only; a component whose code
  carries no identifying text is reported as an unidentified group, not guessed.
- Without a package database or a known-file database, a binary that states no release (most X11, PAM and
  Kerberos libraries, for example) is reported by name with its ABI version and version floor, not with a
  release: on a Debian-family image stripped of its package database, about a third of the packages that ship
  binaries are in this position.
- Versions come from what the binary says; a distribution's package revision is kept as the component version
  and the upstream version is used for the CPE.
