# Round 10, lane u10/real: public embedded images

Method as in `real9.md`: extraction-only runs (`Extractor.scan`, default `Limits`, isolated workers), one image at a
time, every `data`/unknown leaf, warning, limit and carve failure classified. Downloads under
`D:\firmbom-work\u10\dl\real\` (deleted after the scan). All eight images below finished with no limits, no errors, no
carve failures and no unextracted containers (the machine was lightly loaded: 18-80 s each).

## Images (OpenWrt 25.12.6, downloads.openwrt.org; the plan's other candidates have no public prebuilt image)

| Image | Size | Nodes | Result |
|---|---|---|---|
| ath79/generic 8dev carambola2 sysupgrade | 7.1 MB | 1,534 | 49 s. uImage + LZMA kernel, squashfs (OpenWrt now uses apk: package lists, empty `.list` files) |
| ipq40xx/generic alfa ap120c-ac factory | 10.4 MB | 1,572 | 79 s. UBI with the squashfs volume, FIT (`fdt-fit` x3). `data`: ath10k `board-2.bin` (QCA-ATH10K-BOARD container, no public layout) |
| lantiq/xrx200 avm fritz3370 sysupgrade | 8.5 MB | 1,635 | 55 s. EVA kernel, tar, squashfs, bspatch. `data`: Lantiq PHY / VDSL firmware blobs |
| realtek/rtl838x d-link dgs-1210-10p sysupgrade | 6.6 MB | 1,214 | 19 s. two uImages, squashfs. Only `modules.builtin.modinfo` is `data` |
| mvebu/cortexa9 buffalo ls220de sysupgrade | 9.5 MB | 1,462 | 33 s. tar with ubifs root, `arm-zimage` kernel, uImage ramdisk. `data`: `initrd.buffalo` (finding 3) |
| bcm27xx/bcm2711 rpi-4 squashfs factory `.img.gz` | 15 MB (gz) | 2,082 | 52 s. MBR, FAT (356 dtb, `kernel8.img`, `start4*.elf` pieces), squashfs root. 54 `data` leaves (below) |
| x86/64 generic ext4 combined `.img.gz` | 13.6 MB (gz) | 1,681 | 52 s. MBR, ext4 x2, 2 `linux-bzimage`. 73 `data` leaves: linux-firmware blobs, GRUB `boot.img`/`core.img` |
| sifiveu/generic unmatched ext4 sdcard `.img.gz` | 9.7 MB (gz) | 1,285 | 25 s. GPT, FAT, ext4; loader2 FIT with `uboot.bin` and `opensbi.bin`; the kernel is a `pe` (EFI stub) |

## Findings (non-empty `data` leaves)

| # | Region | Class | Disposition |
|---|---|---|---|
| 1 | `kernel8.img`, the raw arm64 `Image` (12.9 MB, header at 0, magic `ARM\x64` at 56) | missing name | added `arm64-image` (named leaf) |
| 2 | `regulatory.db` (wireless-regdb, magic `RGDB`, version 20) in every image | missing name | added `wireless-regdb` (named leaf) |
| 3 | `initrd.buffalo`: a 64-byte U-Boot legacy header "OpenWrt fake ramdisk", data size 0. The `uimage` handler does not open an image without payload | missing name | added `uimage-empty` (named leaf; the header CRC must agree) |
| 4 | Raw RISC-V `Image` (header `RSC\x05`): none met in a non-EFI form this round | missing name, not verified on a real sample | added `riscv-image` from the kernel document; spec-only tests |
| 5 | Wireless/NIC firmware: Realtek `rtl_nic/*.fw` (`rtl8xxx` with a 4-byte version header), Broadcom/Cypress `brcmfmac*.bin` and `.clm_blob` (`HDR0`, `BLOB`), Intel `i915/*_dmc.bin`, Intel `bnx2-*.fw`, Lantiq `xrx200_phy*.bin` and `xcpe_*.bin`, ath10k `board-2.bin` | closed by design | vendor firmware loaded into a device; no public layout (as in round 9) |
| 6 | `modules.builtin.modinfo` (NUL-separated `key=value` strings of the built-in kernel modules) | closed by design | a string table, no members |
| 7 | Raspberry Pi VideoCore `start*.elf` pieces and `fixup*.dat` | closed by design | same as round 9 finding 4 |
| 8 | GRUB `boot.img` (512 bytes) and `core.img` (153,833 bytes: GRUB's own compressed kernel + modules, `lzma` inside) | closed by design here | GRUB image format has no public member table; it is an executable image, not a container |
| 9 | 0-byte files (`.list`, `.placeholder`, `lock`, `triggers`) | empty files | nothing to open |
| 10 | sifiveu `loader1.img` (1 MiB, SPL + padding) and `opensbi.bin`, `uboot.bin` (raw RISC-V code) | closed by design | raw machine code with no header |

## Added

- `extract/handlers/real10_named.py`: four named leaves (`Handler.named_leaf`: tried at offset 0 of a file nothing else
  identified, never opened, the node stays `data` and gets `meta["named_leaf"]`): `arm64-image` (header per
  `Documentation/arch/arm64/booting.rst`; reserved words and flag bits zero, text offset 4 KiB aligned, PE offset zero or
  pointing at `PE\0\0`), `riscv-image` (`Documentation/arch/riscv/boot-image-header.rst`), `wireless-regdb` (kernel
  `net/wireless/reg.c` `struct fwdb_header`/`fwdb_country`: magic, version 20, a list of 2-character country entries
  each with a 4-byte-aligned pointer inside the file and past the list) and `uimage-empty` (U-Boot `image.h`; data size
  0, data CRC 0, header CRC-32 recomputed).
- Verified on real data: `kernel8.img` (OpenWrt RPi 4), `regulatory.db` (182 countries; the kernel's own struct layout;
  not compared with a second tool), `initrd.buffalo`. `riscv-image`: not verified on a real sample.
- Tests: `tests/test_real10_named.py` (27 pass); `test_size_ratchet.py`, `test_architecture.py`, `test_eng9_named.py`,
  `test_fuzz_harness.py` pass. Fixtures: `tests/fixtures/real10/` (14 KB, `README.md`).
- Fuzz: `bench fuzz` was not run (named leaves have no magic and the harness rebuilds the corpus magic index, a large
  scan the brief forbids on the shared disk). Instead 80,000 mutated headers (byte and bit changes, truncation,
  insertions) of the four probes ran with no exception.

## Not done

- Zephyr/mcuboot, FreeRTOS/ThreadX demo binaries, Android Automotive/cuttlefish, Chromium OS recovery, Raspberry Pi
  OS, Yocto genivi/meta-ivi: no small public prebuilt image was found in the time spent (AAOS and Raspberry Pi OS are
  multi-gigabyte; Zephyr and FreeRTOS publish sources, not binaries). Only OpenWrt targets were scanned.
- The `uimage` handler (outside this lane) could open an empty image as an empty member list instead of declining.
