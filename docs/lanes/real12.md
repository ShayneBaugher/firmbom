# Round 12, lane u12/real: public images, TP-Link headers and named leaves

Method as in `real11.md`: extraction-only runs (`Extractor.scan`, default `Limits`, isolated workers), one image at a time,
every `data` leaf, warning, limit and carve failure classified. Downloads under `D:\firmbom-work\u12\dl\real\` (deleted
after the scan).

## Added

* `handlers/real12_tplink.py` - `tplink-fw`: the TP-Link version 1 / 2 firmware header (512 bytes, big-endian; layout of
  `struct fw_header` and the `inspect` routine of `mktplinkfw.c`, https://github.com/openwrt/firmware-utils, read for the
  layout only). Opened at offset 0 of an unidentified file (`zero_probe`), only when the version word is `0x01000000` or
  `0x02000000`, vendor and version strings are printable, `fw_length` fits the file, the kernel starts at 512, and the
  kernel / rootfs / boot ranges are inside the image and do not overlap. Members `kernel.bin`, `rootfs.bin`, `boot.bin`
  (when present). `md5sum1` is verified (MD5 of the whole file with the field replaced by one of two published 16-byte
  salts); the result is `meta.header_md5` (`verified` / `mismatch` / `unset`; a mismatch is a warning, the ranges are still
  emitted because they are bounds-checked slices). Verified on a real image (OpenWrt 25.12.6 mpc85xx/p1010 TL-WDR4900 v1
  `squashfs-factory.bin`, 16 MB): MD5 agrees, the kernel range holds the loader and kernel uImages, the rootfs range opens
  as squashfs (before: the file was an unnamed `data` blob with carved members). Tests `tests/test_real12_tplink.py` (12);
  `bench fuzz tplink-fw` 120 s seed 1: 20,044 executions, no finding (a 20 s run with seed 2 reported one "hang" whose
  traceback is inside the harness `mkdir` on the slow disk; the input replays in 0.6 s).
* `handlers/real12_named.py` - eight named leaves (`Handler.named_leaf`: the node stays `data`, `meta.named_leaf` carries
  the name and facts). Every detector checks the whole file or a checksum, not a magic alone:

  | name | what | strictness | verified on |
  |---|---|---|---|
  | `terminfo-compiled` | ncurses compiled terminfo (`term(5)`) | sizes add up to the file, or to the file plus a well-formed extended block checked to the last byte | 44/44 files of Ubuntu 24.04 `ncurses-base`, 7 of the Debian installer initrd |
  | `kmod-index` | `modules.{dep,alias,symbols,builtin}.bin` (libkmod-index) | whole trie walked: every offset inside the file, no node twice, last node ends at EOF | 4 Debian + 5 Alpine files |
  | `ld-so-cache` | glibc `ld.so.cache` (new format, old+new read the same way) | string table length equals the file, every key/value offset inside the table and NUL-terminated, extension sections end at EOF | Ubuntu 24.04 `/etc/ld.so.cache` (853 entries). The `ld.so-1.7.0` form: not verified on a real sample |
  | `openpgp-keyring` | binary OpenPGP key files (RFC 4880/9580) | packet chain ends at EOF, first packet a key with a known version, known tags only, no partial lengths | 10 Debian archive keyrings |
  | `cirrus-wmfw` | Cirrus Logic DSP firmware (`wmfw.h`) | region chain ends at EOF, core in {1,2,4} | 367/367 linux-firmware files (Alpine modloop) |
  | `cirrus-wmdr` | Cirrus Logic coefficient/tuning `.bin` (`WMDR`) | item chain (padded to 4) ends at EOF | 1,033/1,033 files |
  | `rp2040-image` | RP2040 flash image: 256-byte stage 2 boot loader | CRC-32/MPEG-2 of the first 252 bytes equals the last word (datasheet "Bootrom") | 4 Meshtastic `.uf2` images (the fixture is their first 512 bytes) |
  | `esp-app-image` | ESP32-family application image (ESP-IDF "Firmware Image Format") | segment chain, XOR checksum byte and, when flagged, the appended SHA-256 all agree | esptool 4.7.0 output; Meshtastic ESP32-C3 `app.bin` x4 and the bootloader and bleota images |

  Fixtures `tests/fixtures/real12/` (about 150 KB, `README.md` says how each was obtained). Tests
  `tests/test_real12_named.py` (46 with the ratchet and architecture tests: real files named, wrong-format
  cross checks, truncation, noise, wild offsets, loops, 20,000 mutated headers with no exception and no slow case).
  `bench fuzz` was not run for these (named leaves have no magic; the harness would rebuild the corpus magic index, a
  large scan the brief forbids on the shared disk), as in `real10.md`.

## Images scanned (all default `Limits`, no errors, no unextracted containers)

| Image | Size | Nodes | Result |
|---|---|---|---|
| OpenWrt 25.12.6 bcm53xx/generic asus_rt-ac68u squashfs `.trx` | 7.7 MB | 1,392 | 18 s. `trx`, LZMA, UBI with the squashfs root. `data`: the decompressed raw ARM kernel (12 MB), `modules.builtin.modinfo` |
| imx/cortexa9 gateworks_ventana squashfs `.ubi` | 10.6 MB | 1,529 | 16 s. UBI with a ubifs boot volume (two uImages, dtbs) and squashfs root |
| imx/cortexa9 solidrun_cubox-i squashfs combined | 22.8 MB | 1,495 | 36 s. MBR, ext4, squashfs, FIT, U-Boot; one warning (the sdcard image is shorter than its last partition, as in `real11.md`) |
| kirkwood/generic cisco_on100 squashfs factory | 9.4 MB | 1,344 | 15 s. uImage, UBI, two squashfs |
| mpc85xx/p1010 tplink_tl-wdr4900-v1 squashfs factory | 16.3 MB | 1,537 | 12 s after `tplink-fw` (see above) |
| octeon/generic ubnt_edgerouter-lite sysupgrade `.tar` | 16 MB | 1,349 | 17 s. tar, two squashfs |
| sunxi/cortexa7 cubieboard2 squashfs sdcard `.img.gz` | 7.8 MB | 1,408 | 15 s. MBR, FAT, uImage, FIT, squashfs |
| Alpine 3.x x86_64 netboot `vmlinuz-lts` | 15 MB | 8 | 14 s. two `linux-bzimage`, gzip, ELF, cpio |
| Alpine netboot `initramfs-lts` | 27 MB | 1,196 | 24 s. cpio, 95 zstd firmware members, 377 ELF. 5 kmod indexes now named |
| Alpine netboot `modloop-lts` (squashfs of kernel modules + firmware) | 328 MB | 13,004 | 248 s, 11,880 files, no limits. 1 carve failure: a zlib-looking window inside the zstd-decoded `ql2900_fw.bin` (`invalid stored block lengths`), the same class as `real9.md` |
| Debian 13 armhf netboot (`netboot.tar.gz`) | 39 MB | 3,563 | 44 s. 972 dtb, `arm-zimage` kernel, `initrd.gz` cpio, 674 xz modules. 1 limit: `magicless-format search capped (6144 probes)` on a small table |
| Meshtastic 2.7.26 `firmware-nrf52840.zip` | 46 MB | 323 | 172 s. 46 uf2 + 45 DFU zips + intel-hex; 95 members named `cortexm-image`. Limits: `stream search stopped after 24 decodes` / `transform search stopped after 6 full passes` on raw Cortex-M members (finding 2 of `real11.md`) |
| Meshtastic `firmware-rp2040.zip`, `firmware-rp2350.zip`, `firmware-stm32.zip`, `firmware-esp32c3.zip` | 0.3-5 MB | 5-26 | 3-21 s. uf2 opens; `factory.bin` opens via the ESP partition table; app images were unnamed `data` before `esp-app-image` |
| Mender demo artifact (`mender-demo-artifact.mender`) | 1.6 MB | 31 | 1 s. `mender` opens, no `data` leaf |
| OpenWrt 25.12.6 armsr/armv8 squashfs combined-efi `.img.gz` | 13.4 MB | 1,738 | 13 s. GPT, FAT, squashfs. `data`: GPT partition 128 (BIOS boot, 244,736 bytes, GRUB core image: closed as in `real10.md` finding 8) |
| qualcommax/ipq807x aliyun_ap8220 squashfs factory `.ubi` and initramfs `.itb` | 14 MB, 13.7 MB | 1,698 / 1,700 | 12 s, 11 s. UBI, FIT, arm64 `Image` named, initramfs cpio. `data`: Qualcomm split firmware `q6_fw.bNN`, `m3_fw.bNN` (MDT segments; the `b01` pieces open as header/code), ath11k `board-2.bin` |
| ramips/mt7620 alfa tube-e4g squashfs sysupgrade | 7 MB | 1,901 | 10 s. uImage, LZMA, squashfs. `data`: the raw MIPS kernel (9 MB) |
| bcm4908/generic asus_gt-ac5300 squashfs `.bin` | 12.2 MB | 11 | 4 s, but **incomplete**: see finding 3 |

## Residual `data` leaves (classification)

| Region | Class | Disposition |
|---|---|---|
| ARM raw `Image` (decompressed `zImage` payload, 12-23 MB, no header) plus `decompressor-stub.bin` / `tail.bin` | closed by design | a flat 32-bit ARM kernel has no header; the stub and tail are bytes of the zImage wrapper |
| MIPS / PowerPC raw kernel, `MPC85xx_SPI_loader.bin`, `u-boot-dtb.img`, `U-Boot_*.bin` | closed by design | raw machine code |
| `modules.builtin.modinfo` | closed by design | NUL-separated `key=value` strings of the built-in modules |
| Nordic DFU init packets (`*.dat`, 14 bytes: device type, revision, application version, SoftDevice list, CRC-16 of the sibling `.bin`) in the Meshtastic OTA zips (44) | closed by design here | too short to identify without the sibling; the CRC belongs to the neighbouring `.bin` and the named-leaf hook sees one file only |
| ESP `nvs.bin`, `otadata.bin` (partition members) | closed by design | NVS and otadata have a public layout (ESP-IDF docs) but carry device state, not code; not named this round |
| Cirrus `wmfw` / `WMDR`: now named. Other linux-firmware (`mt7*`, `rtl_nic`, `iwlwifi *.ucode`, `qed`, `bnx2x`, `cxgb*`, `ene-ub6250`, `.cis`, `.clm_blob`) | closed by design | vendor firmware loaded into a device with no public layout (as `real9.md` finding 5) |
| `unifont.bgf` (Bogl `BGF1`), screen `utf8encodings` tables of the Debian installer | not named | small installer data files; no public format document found |
| Alpine abuild key `*.rsa.pub` (512 bytes, binary) | not named | a single 512-byte file |

## Findings for the coordinator (outside this lane)

1. Nothing needed outside scope. `Engine._process` now names a leaf that only has carved members (the finding 1 of
   `real11.md` is fixed).
2. The salvage search noise (`stream search stopped after 24 decodes`, `transform search stopped after 6 full passes`,
   `magicless-format search capped`) still fires on raw Cortex-M members of uf2 files and on a small table in the Debian
   netboot. Harmless but noisy; a cheap reject for blobs that a named leaf already identifies (`cortexm-image`,
   `rp2040-image`, `esp-app-image`) would save the work.

3. **A JFFS2 handler claims the whole file and hides a UBI behind it** (outside this lane: `fs` scope). The BCM4908 image
   (`asus_gt-ac5300-squashfs.bin`, 12,189,716 bytes) is a JFFS2 volume (`cferam.000`, `vmlinux.lz`, `94908.dtb`; its last
   node ends at `0x3a3736`) padded with `0xFF` to 8 MiB, followed at `0x800000` by a UBI volume (29 `UBI#` erase blocks, a
   squashfs `hsqs` at `0x84_2000`). `jffs2` opens as the root with `length` = the file, so the carver never sees the UBI and
   the OpenWrt root file system (about 3.5 MB, 1,300 files) is missing from the result; no "unextracted" or "unknown" entry
   says so. Fix in the jffs2 handler: end the match at the last valid node (or at the `0xFF` padding) so the remainder is a
   gap for the carver. Reproduce with `https://downloads.openwrt.org/releases/25.12.6/targets/bcm4908/generic/openwrt-25.12.6-bcm4908-generic-asus_gt-ac5300-squashfs.bin`.

## Not done / not verified

* `ld-so-cache` with the old `ld.so-1.7.0` block in front: layout from `dl-cache.h`, no real sample.
* RP2350 images (picobin blocks): the datasheet layout was not read this round; the two `.uf2` members stay `data`.
* Zephyr/MCUboot, PlatformIO, ESP-AT, RAUC: no public prebuilt release artifact found (ESP-AT, RAUC publish sources or
  multi-gigabyte images); Fedora CoreOS and Raspberry Pi OS were over the size limits of the brief.
