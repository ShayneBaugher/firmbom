# firmbom coverage against Cybellum and Black Duck BDBA

Branch `integration/pro-engine` (firmbom main plus the app, super and QNX work replayed from `continuous/hardening-and-refactor`). "Before" is main before that work; "Now" is this branch. Verification says how each "Now" status was checked:

- **tests**: covered by the named test files (or a named test function), which run in the full suite on this branch.
- **scan**: a scratch scan of synthetic input in this pass.
- **grep**: the code and data were searched for the feature; no run.
- **spec**: checked against a public document (the source named).
- **not verified**: written but not run against any real sample.

"Partial" means the feature exists for some variants only. No real third-party sample (app, bundle, firmware, signed binary) was used in this pass; every fixture is built in code from invented names.

## Owner-required items

| Item | Before | Now | Verified by | Notes |
|---|---|---|---|---|
| APK manifest: package, version, min/target SDK, permissions, exported components | partial | supported | tests (`test_apk_manifest_props`) | Booleans, codenames and the 4000-character cap are covered. Binary AXML only; no real APK run. |
| AAB (module protobuf manifests) | missing | partial | spec (aapt2 `Resources.proto` read from AOSP HEAD: `XmlNode.element` 1; `XmlElement.name` 3, `attribute` 4, `child` 5; `XmlAttribute.name` 2, `value` 3, `resource_id` 5, `compiled_item` 6); tests (`test_android_bundles`) | Attributes carried only as compiled items (SDK levels, versionCode, some exported flags) are not read from AABs. No real bundle run. |
| XAPK | missing | supported as container; manifest read | tests (`test_xapk_manifest`) | `manifest.json`: `package_name`, `version_name`, `version_code`, `split_apks[].id`. The format is de-facto, with no published standard. |
| APKS (split APK sets) | missing | supported as container | tests (`test_android_bundles`) | Splits are ordinary APKs, so each yields a candidate under the same package. |
| DEX class analysis (OkHttp, Retrofit, Gson, Firebase, Kotlin ...) | supported | supported | tests (`test_java_classes*`, `test_dex_more`) | Prefix table; versions only where the class set carries them. |
| Native `lib/<abi>/*.so` analysis | supported | supported | grep (`analyze/elf.py`, `binary_meta.py`) | |
| Gradle / Maven metadata | supported | supported | grep (`pkg_lang.py`, `java_classes.py`) | |
| APK signing certificates | supported | supported | tests (`test_apk_signing*`) | v1, v2, v3; AOSP sample keys flagged. |
| IPA (zip with `Payload/*.app`) | missing | supported | tests (`test_ios_meta`, IPA case) | Kind `ipa`; bundles read from the payload. |
| iOS Info.plist (XML and binary) | missing | supported | tests (`test_plist`, `test_plist_fuzz`, `test_ios_meta`) | Bounded reader; DOCTYPE accepted, entities refused. |
| Mach-O thin and fat | supported | supported | tests (`test_macho_*`) | |
| Embedded frameworks as components | partial | supported | tests (`test_ios_meta`, `test_ios_frameworks`) | From `*.framework/Info.plist`. |
| CocoaPods / SPM / Carthage | missing | partial | tests (`test_ios_frameworks`) | Heuristic: `org.cocoapods.*` identifiers, and build-layout paths (`Carthage/Build/`, `checkouts/`, `.build/`, `SourcePackages/`, `Pods/`). No symbol fingerprints. |
| Entitlements | missing | supported | tests (`test_macho_entitlements`, `test_der_entitlements`) | XML slot (5) and DER slot (7, magic `0xfade7172`; slot and magic checked against apple-codesign's `CodeSigningSlot`). DER tag layout from apple-codesign's `plist_der.rs`, not from an Apple document. No real signed binary run. |
| FairPlay-encrypted binaries (LC_ENCRYPTION_INFO cryptid) | missing | supported | tests (`test_macho_entitlements`, `test_ios_meta`) | Flag `firmbom:fairplay_encrypted`; not a crash. |
| Android super: sparse, LP metadata, logical partitions | supported | supported | tests (`test_partitions_boot`, `test_super_slots_retrofit`) | Sparse-wrapped super checked end to end through the scan. |
| Super A/B slots | partial | supported | tests (`test_partitions_boot`: `system_a`, `vendor_a`) | Both logical partitions named with their slot suffix. |
| Super virtual A/B (COW snapshots) | missing | supported as a listing | tests (`test_super_slots_retrofit`) | Partition listed with its size and a note that its contents are snapshots; not read. |
| Super retrofit (extents on another block device) | missing | partial | tests (`test_super_slots_retrofit`) | Named as "block device X (retrofit)"; the other device is not in this image, so its data is not extracted. |
| ext4 / erofs inside super | supported | supported | tests (existing `test_erofs*`, `test_ext*`) | |
| QNX IFS, plain (with and without startup header) | supported | supported | tests (`test_qnx_erofs`, `test_qnx_more`: 100 QNX and UCL tests run for this pass, all passed) | |
| QNX IFS, compressed: zlib, LZO, UCL, big-endian | supported | supported | tests (`test_qnx_erofs` zlib, UCL; `test_qnx_more` LZO; `test_qnx_ifs_be_signature`) | Run end to end through the scan in the existing tests. |
| QNX6 power-safe fs | supported | supported | tests (`test_qnx_erofs` `test_qnx6_tree`, `test_qnx_more` indirect trees, big-endian) | |
| QNX EFS | missing | missing: no public spec found | spec (search for an EFS/mkefs layout returned only QNX4 documentation, a different filesystem) | Not implemented from memory. |
| QNX package / version | partial | partial | tests (`test_compose_e2e`, QNX component case) | OS version from the startup header and component strings; no package database. |

## Other Cybellum and BDBA families

| Item | Before | Now | Verified by | Notes |
|---|---|---|---|---|
| Embedded Linux package DBs: dpkg, rpm, apk, opkg, pacman, portage, alpm, conda | supported | supported | tests (`test_pkgdb`, `test_pkg_*`) | |
| Embedded Linux kernel config, modules, device tree | supported | supported | tests (`test_kernel_*`, `test_device_tree`) | |
| Windows PE / .NET | supported | supported | tests (`test_pe_more`, `test_dotnet`) | |
| WinCE | supported | supported | tests (`test_wince*`) | |
| VxWorks | supported | supported | tests (`test_vxworks*`) | |
| UEFI modules and firmware volumes | supported | supported | tests (`test_uefi*`) | |
| Bootloaders (U-Boot env, SoC boot) | supported | supported | tests (`test_uboot*`, `test_soc_boot*`) | |
| Microcode and Intel ME | supported | supported | tests (`test_microcode*`, `test_intel_me*`) | |
| Containers: OCI image layouts, `docker save` | partial | supported | grep (`containers.py` docstring: `oci-layout` + `index.json`, and `manifest.json` from `docker save`); tests (`test_containers`, `test_oci_multiarch`, `test_oci_index_cycle`, `test_oci_ref_name_tag`) | |
| Languages: Python, npm, Java, Rust crates, Erlang, Perl, Qt | supported | supported | tests (`test_pkg_lang*`, `test_rust_crates*`, `test_qt_plugins*`) | |
| Licences | supported | supported | tests (`test_licenses*`) | |
| Crypto algorithms and material | supported | supported | scan (PEM private key detected as a cryptographic asset) | |
| Hardening per binary | supported | supported | grep (`analyze/elf.py` hardening facts; emitted by compose) | |
| Credentials (passwords, API keys) | partial | partial | grep (no password or API-key detector found; private keys are detected as cryptographic assets) | Only keys are covered. |
| FreeRTOS | partial | supported | scan (`FreeRTOS Kernel V10.4.3` in a binary identified as freertos 10.4.3) | Signature pack entry with version pattern. |
| SafeRTOS, OpenRTOS | missing | supported | grep (`signatures.json`: `safertos`, `openrtos`, version patterns) | Not scanned. |
| Zephyr | missing | supported | scan (`Zephyr OS build v3.2.0` identified as zephyr 3.2.0) | |
| ThreadX (Azure RTOS) | missing | supported | scan (`ThreadX Version 6.1.9` identified as threadx 6.1.9) | |
| Integrity (Green Hills) | missing | supported | grep (`signatures.json` `integrity` version pattern; `linker_map.py` Green Hills linker) | Not scanned. |
| embOS, NuttX, RTEMS | missing | supported | grep (`signatures.json`: `embos`, `nuttx`, `rtems` with version patterns) | Not scanned. |
| Bare-metal / MCU images | partial | partial | grep (`extract/handlers/mcu_images.py`; linker-map detectors) | No per-SoC identification. |
| ThreadX / Zephyr version strings (earlier row) | missing | supported | scan (above) | Replaces the earlier "missing" row. |

## Open items

- QNX EFS: no public spec found; missing until a layout source is available.
- AAB: no real bundle run; attributes given only as compiled items are not read.
- Super retrofit: the second block device's partitions are not read from this image.
- CocoaPods / SPM / Carthage: no symbol fingerprints.
- Credentials: passwords and API keys are not detected.
- Entitlements: DER layout checked against an open-source encoder, not a published Apple document.
- Every "supported" row without a `tests` or `scan` source has not been exercised on a real sample.
