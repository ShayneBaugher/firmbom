# Round 4, lane u4/real: public images through firmbom

Method: download public firmware, BSP and OS images (automotive and embedded first), scan each with
`firmbom scan <image> -o out -f json tree` using this worktree's `src`, read `scan.json` (`unextracted`,
`limits_hit`, `carve_failures`, `errors`, `coverage`) and `tree.jsonl` (`fmt`, `extracted`, `meta.warnings`,
`meta.unknown_regions`) and classify every region that ended as `data`/unknown or opened with a warning:
bug, missing format, or closed by design. Sources are public; none is committed (fixtures are cut or rebuilt, see
`tests/fixtures/real4/README.md`).

## Images scanned

| Image | Source | Size | Result |
|---|---|---|---|
| OpenWrt 23.05.5 ramips/mt7621 sysupgrade (uImage + LZMA kernel + squashfs) | downloads.openwrt.org | 6.5 MB | opened, 155/155 executables identified |
| OpenWrt 23.05.5 armsr/armv8 squashfs combined (gzip, GPT, FAT, squashfs) | downloads.openwrt.org | 11.6 MB (gz) | opened; one all-zero BIOS-boot partition left as data |
| MicroPython RP2040 `.uf2` | micropython.org | 0.7 MB | opened to the flash image; raw Cortex-M code stays data |
| MicroPython ESP32 `.bin` (partition table + app) | micropython.org | 1.7 MB | partition table opened; app image kept whole (design) |
| Debian installer netboot armhf (tar.gz: kernel, initrd, dtbs, u-boot script) | deb.debian.org | 39 MB | opened (initrd, 674 xz modules, 972 dtbs); u-boot script fixed |
| Yocto 5.0.4 qemuarm64 `core-image-full-cmdline` ext4 rootfs | downloads.yoctoproject.org | 401 MB | opened (6,613 files, 786/786 executables, 615 components) |
| Yocto 5.0.4 / AGL salmon 19.0.4 qemuarm64 kernel `Image` | downloads.yoctoproject.org, archive.automotivelinux.org | 24 MB, 26 MB | opened (EFI-stub PE `Image`) |
| Ubuntu 24.04 `ovmf` 2024.02 (OVMF_CODE_4M.fd, OVMF_VARS_4M.ms.fd), `qemu-efi-aarch64` (QEMU_EFI.fd) | Ubuntu archive | 3.6 MB, 0.5 MB, 2 MB | FFS volumes opened; TE images and the variable store were not (fixed) |
| Ubuntu 24.04 `u-boot-qemu` (arm64 `u-boot.bin`, x86-64 `u-boot.rom`) | Ubuntu archive | 1.5 MB, 2 MB | raw bootloader binaries, data by design |
| Tizen Unified headless armv7l rootfs tar.gz | download.tizen.org | 287 MB | opened (7,230 files, 3,954 executables) |
| Tizen Unified boot armv7l rpi tar.gz (boot/modules/hal images) | download.tizen.org | 29 MB | opened; hal.img symlinks were not (fixed) |
| Android Automotive 14 (API 34, ext9) x86_64 emulator image: `kernel-ranchu`, `ramdisk.img`, `vendor.img` | dl.google.com | 17 MB, 1.8 MB, 134 MB | opened (bzImage, lz4 ramdisk cpio, vendor GPT/ext4 with AVB footer) |
| Ubuntu Core 24 arm64+raspi (xz, MBR + FAT seed + squashfs snaps + ext4) | cdimage.ubuntu.com | 329 MB (xz) | opened (17,001 files, 6,271 executables); the kernel initrd was not (fixed, finding 15) |

## Findings

| # | Region | Class | Disposition |
|---|---|---|---|
| 1 | Debian `tftpboot.scr`: a U-Boot script image (type 6) whose compression byte says gzip came out as `payload.gz` of plain text, ending as data | bug | fixed: `boot.py` UImage emits `<name>.sh`, the size table + script (U-Boot `image_multi_getimg`); test `test_real4_misc.py::test_uimage_script_*` |
| 2 | UEFI Terse Executable (`.te`, every PEI module) ended as data in QEMU_EFI and in other EDK2 builds | missing format | added `real4_te.py` (handler `uefi-te`): rebuilds a PE (`image.efi`) from the TE header and section table; checked with pefile against the TE's own bytes |
| 3 | `OVMF_VARS_4M.ms.fd`: NVRAM variable store inside a firmware volume: "contents not unpacked", "yielded no members" | missing format | added `real4_varstore.py` (handler `uefi-varstore`): variables in force (30, same names and sizes as `virt-fw-vars`), Secure Boot signature lists as `.certs/<n>.der` (9 X.509 certificates picked up as components) |
| 4 | Tizen `hal.img` (ext4 with 128-byte inodes): `ext entry lib/libhal-backend-*.so: _Bad: block 1751279980 is beyond the filesystem` | bug | fixed in `fs_a.py`: a fast symlink has `i_blocks == 0`, or one block when an extended-attribute block is attached; the old test treated every xattr-labelled symlink as a block-mapped one |
| 5 | Yocto ext4 first scan: ten `ext directory ... Invalid argument` warnings | not a bug | my download had stopped at 177 of 401 MB; the image is truncated and the warnings were right; complete image opens cleanly |
| 6 | MicroPython ESP32 `factory.bin` (single ESP32 app image, magic 0xE9) stays one file | closed by design | `mcu_images.Esp8266Image` documents that a lone application image is kept whole (its strings only count together) |
| 7 | OpenWrt armsr partition 128 (BIOS boot, 244,736 bytes, all zero) listed as `data` | closed by design | an empty partition; nothing to read |
| 8 | MIPS uImage kernel: LZMA payload is a raw MIPS `vmlinux.bin` (9.2 MB) and a 5.7 KB load stub in front | closed by design | raw kernel image, no container; version is read from its strings |
| 9 | `kernel-ranchu` bzImage: 30,956 trailing bytes after the compressed payload | closed by design | the x86 decompressor's own code |
| 10 | RP2040 flash image, `u-boot.bin` (arm64), `u-boot.rom` (x86-64), VideoCore `start4.elf` images | closed by design | raw bootloader/firmware binaries without a container layout |
| 11 | Android `precompiled_sepolicy` (SELinux binary policy), binary XML and `resources.arsc` inside overlay APKs, `*.hcd`, `mt7662*.bin` | closed by design | opaque blobs; the AXML members are read by `analyze/detectors/android_meta.py` |
| 12 | Tizen `hal.img/lib/rpm/Packages` (Berkeley DB rpm database of the HAL partition) is data and no components come from it | outside the lane (analyze) | the rpm detector only looks under `/var/lib/rpm` and `/usr/lib/sysimage/rpm`; the HAL root is `lib/rpm` |
| 13 | UEFI PE modules from OVMF and QEMU_EFI: 0 of 127 / 99 identified | outside the lane (analyze) | extraction is complete; naming EDK2 modules by GUID is detection work |
| 15 | Ubuntu Core 24 kernel/initrd.img (one 25 MiB zstd frame, first block 69,014 bytes): not opened; 159 carved zlib/zstd/cpio fragments instead, 7.5 MB high-entropy gap, cpio warnings, carve probe limit hit | bug | fixed in cod_frames.py: the zstd probe read 64 KiB, a block can be 128 KiB and the reader yields nothing before a whole block is in; now opens as initrd.img.out (cpio, 71.5 MB, 1,451 nodes). Test 	est_zstd_frame_whose_first_block_is_larger_than_the_probe_input (built stand-in, fails before) |
| 14 | Tizen headless rootfs reports `platform unknown` for 3,954 ELF files | outside the lane (analyze) | not an extraction fault |

## Added or changed

- `src/firmbom/extract/handlers/boot.py`: script images (finding 1).
- `src/firmbom/extract/handlers/real4_te.py`: UEFI TE images (finding 2). Reference: UEFI PI specification vol. 1
  (TE image format) and EDK2 `EFI_TE_IMAGE_HEADER`. Verified on 10 TE images cut from `QEMU_EFI.fd` (aarch64): pefile
  parses the rebuilt PE, machine, image base, entry point and every section's bytes equal the TE's. Not verified on a
  real x64 or ARM32 TE (only the aarch64 sample was available); the rebuilt PE uses file/section alignment 1.
- `src/firmbom/extract/handlers/real4_varstore.py`: NVRAM variable stores (finding 3). Reference: EDK2
  `VariableFormat.h`, UEFI specification "Signature Database". Verified against `virt-fw-vars` (python package
  `virt-firmware`) on `OVMF_VARS_4M.ms.fd`: same 30 variables by name and size. Only the authenticated store layout
  was seen in a real file; the plain layout (`DDCF3616-...`) is implemented from the header but not verified.
- `src/firmbom/extract/handlers/fs_a.py`: fast symlink test (finding 4).
- `src/firmbom/extract/handlers/cod_frames.py`: zstd probe input (finding 15).
- Tests: `tests/test_real4_misc.py`; fixtures: `tests/fixtures/real4/` (README lists the exact sources and commands).

## Not done

- AAOS system.img (5.9 GB GPT disk, 52,000 extracted files): extraction finished (about 14 GB of work files) but the analysis stage had not finished after 90 minutes on a loaded machine, so it was stopped and its findings are unknown. Re-run it on a quiet machine; budget about 20 GB of disk.
- AGL salmon IVI demo (gl-ivi-demo-qt-qemuarm64.ext4.xz, 721 MB) was downloaded and deleted unscanned (disk budget); Yocto's ext4 stands in for the same layout.
- `python -m bench fuzz` was not run for the new handlers: it rebuilds the corpus G magic index (a large scan) when a handler's magics change, which the brief forbids. Instead a 1,800-case mutation run (truncate, byte and 0xFF-word flips of the real fixtures, probe + extract) found no exception other than NotThisFormat. Run ench fuzz uefi-te and uefi-varstore where the index is cached.
- Not scanned: Zephyr/NuttX/RT-Thread/FreeRTOS demos (no prebuilt public images found that are not a build output), ChromeOS recovery, webOS, QNX BSP, NXP/TI SDK images (download needs a login), Intel IFWI capsules (no public sample located); AGL raspberrypi4/h3ulcb images were not downloaded.
