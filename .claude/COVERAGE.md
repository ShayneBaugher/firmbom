# firmbom coverage against Cybellum and Black Duck BDBA

Status from reading the code on branch `continuous/hardening-and-refactor` (see the file and module named for each row). "Partial" means the feature exists for some variants only. Rows marked "not scan-verified" were not run against a real sample in this pass.

Baseline before this branch's work: the requested Android, iOS, super.img and QNX items were checked first, because they carry the owner's explicit requirements.

## Owner-required items

| Item | Status | Where | Notes |
|---|---|---|---|
| APK manifest (package, versionName/Code, SDKs, permissions, components) | partial | `analyze/detectors/android_meta.py` `_apk` | Package, version and label are decoded from binary AXML. Min/target SDK, permissions and components are not reported yet. |
| AAB / XAPK / APKS split bundles | missing | `extract/handlers/archives.py` kinds: apk, apex, jar, android-ota, zip | An AAB or split bundle is a zip; its inner APKs are extracted, but the bundle itself is not recognised. |
| DEX class analysis to identify libraries (OkHttp, Retrofit, Gson, Firebase, Kotlin ...) | supported | `analyze/dex.py`, `analyze/detectors/java_classes.py`, `data/java_packages.json` | Prefix table; versions only where the class set carries them. Not scan-verified in this pass. |
| Native `lib/<abi>/*.so` analysis | supported | `analyze/detectors/elf.py`, `binary_meta.py`, `signatures.py` | Signature and symbol matching. |
| Gradle / Maven metadata (`*.version`, `pom.properties`) | supported | `analyze/detectors/_lang_java.py`, `pkg_lang.py` | |
| APK signing certificates | supported | `analyze/apk_signing.py` | v1, v2 and v3 blocks; AOSP sample keys flagged. |
| IPA (zip with `Payload/*.app`) | missing | `archives.py` | Detected only as a generic zip. |
| iOS Info.plist (binary and XML) for bundle id and versions | missing | none | No plist parser exists in the codebase. In progress in this pass. |
| Mach-O thin and fat binaries | supported | `analyze/macho.py` | Fat slices, LC_ID_DYLIB, dylib loads, build/platform versions, UUID. |
| Embedded frameworks and dylibs as components | partial | `macho.py` facts only | Dylib names are facts; framework components from `*.framework/Info.plist` are missing. |
| CocoaPods / SPM / Carthage identification | missing | none | Needs framework Info.plist; symbol-name fingerprints are not present. |
| Entitlements | missing | none | |
| FairPlay-encrypted binaries (LC_ENCRYPTION_INFO cryptid) | missing | `macho.py` ignores LC_ENCRYPTION_INFO(_64) | Should be reported, not crash. |
| Android super.img: sparse -> LP metadata -> logical partitions | supported | `extract/handlers/partitions.py`, `_part_android.py` | Geometry and metadata with bounded reads. A/B slots and virtual A/B were not verified end to end in this pass. |
| ext4 / erofs inside super | supported | `_fs_ext.py`, `erofs.py` | |
| QNX IFS (incl. compressed) | supported | `extract/handlers/qnx.py` `QnxIfs` | Startup and imagefs signatures, zlib/LZO blocks. |
| QNX EFS | missing | none | |
| QNX6 power-safe fs | supported | `qnx.py` `Qnx6` | Both endiannesses. |
| QNX package / version detection | partial | `qnx.py` (startup strings) | OS version from the startup header; no package database. |

## Other Cybellum and BDBA families

| Item | Status | Where |
|---|---|---|
| Embedded Linux: dpkg, rpm, apk, opkg, pacman, portage, alpm, conda | supported | `analyze/detectors/pkg_*.py` |
| Embedded Linux kernel config, modules, device tree | supported | `kernel_config.py`, `kernel_modules.py`, `device_tree.py` |
| Windows PE / .NET | supported | `analyze/detectors/pe.py`, `dotnet.py` |
| WinCE | supported | `extract/handlers/wince.py`, `analyze/detectors/wince_os.py` |
| VxWorks | supported | `analyze/detectors/vxworks.py` |
| UEFI modules and firmware volumes | supported | `extract/handlers/uefi.py`, `uefi_modules.py` |
| Bootloaders (U-Boot env, SoC boot) | supported | `uboot_env.py`, `soc_boot.py` |
| Microcode and Intel ME | supported | `microcode.py`, `intel_me.py` |
| Container formats (OCI and similar) | partial | `containers.py` |
| Languages: Python, npm, Java, Rust crates, Erlang, Perl, Qt | supported | `analyze/detectors/pkg_lang.py`, `rust_crates.py`, `erlang.py`, `perl.py`, `qt_plugins.py` |
| Licences | supported | `analyze/licenses.py`, `output/licenses.py` |
| Crypto algorithms and material | supported | `crypto_algorithms.py`, `crypto_material.py` |
| Hardening (per binary) | supported | `analyze/detectors/elf.py`, `pe.py` |
| Credentials | partial | not scan-verified |
| FreeRTOS, ThreadX, Zephyr, Integrity, bare-metal/MCU | partial | `extract/handlers/mcu_images.py`, `signatures.json` entries; no OS-specific detectors |
| Zephyr / ThreadX version strings | missing | none |
| Integrity (Green Hills) | missing | none |

## Work order for this pass

1. iOS Info.plist decoding (bounded XML and binary parser) and framework and app components.
2. IPA archive kind and FairPlay (cryptid) reporting in Mach-O facts.
3. Fuzz coverage for the new parser; then the remaining gaps by value (AAB and split bundles, APK SDK and permissions).
