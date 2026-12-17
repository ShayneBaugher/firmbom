# Round 9, lane u9/real: public embedded and automotive-adjacent images

Method as in `real6.md` / `real8.md`: extraction-only runs (`Extractor.scan`, tree written) with the default `Limits`
(round 8's work-based allowance), one image at a time, every `data`/unknown leaf, warning, limit and carve failure
classified. Downloads under `D:\firmbom-work\u9\dl\real\`, nothing committed except small `mkswap` / `xorriso`
fixtures (`tests/fixtures/real9/README.md`). `Get-MpPreference` could not be read (needs elevation), so no Defender
exclusion was assumed; images were chosen to be small (the largest finished scan is 1.2 GB uncompressed).

## Images

| Image | Source | Size | Result |
|---|---|---|---|
| Yocto 6.1.1 `core-image-minimal` genericx86-64 `.wic.zst` | downloads.yoctoproject.org/releases/yocto/yocto-6.1.1/machines/genericx86-64 | 40 MB (zst), 185 MB | 108 s, 1,425 nodes, no limits/errors. GPT, FAT (EFI), ext4 root. The only `data` leaves: `swap1.img` (a Linux swap partition, 46 MB, **now `swap`**), kmod index files (`modules.*.bin`), `ld.so.cache` |
| Yocto 6.1.1 `core-image-minimal` beaglebone-yocto `.wic.zst` | .../machines/beaglebone-yocto | 24 MB (zst) | 25-34 s, 753 nodes, no limits. MBR, FAT (MLO as TI image, `u-boot.img` FIT, `zImage`), ext4. The two ARM `zImage` files (9.5 MB) were an unnamed 27 KB stub plus a carved gzip whose 23.8 MB output was a leaf with 20 MB of "gap": **now `arm-zimage`** (stub, `Image`, tail). The raw ARM kernel stays an unnamed leaf (see "Raw kernels") |
| Yocto 6.1.1 `core-image-minimal` qemuriscv64 `.wic.qcow2` | .../machines/qemuriscv64 | 21 MB | 689 s on the loaded machine, 751 nodes, no limits. qcow2, MBR, ext4. `data`: `ld.so.cache`, a dropbear host key (SSH key format, closed) |
| Yocto 6.1.1 `core-image-minimal` genericarm64 `.wic.zst` | .../machines/genericarm64 | 112 MB (zst) | 101 s, 5,490 nodes, no limits/errors. GPT, FAT, ext4 (a swap partition too: `swap`), initramfs cpio.gz with 21 Qualcomm MBN, 62 DER. All 400 `data` leaves are linux-firmware blobs (`.bin/.fw/.bts/.clm_blob`, no public layout), kmod indexes and `ld.so.cache` |
| Tasmota 16.1.0 (`tasmota-4M.bin`, `-minimal`, `tasmota32*.bin`, `*.factory.bin` for ESP32, C3, C6, S3), WLED 16.0.1 (ESP01, ESP32, C3, S2, S3) | GitHub releases (arendst/Tasmota, Aircoookie/WLED) | 0.4-3.3 MB each | 12 s, 106 nodes, no limits. `*.factory.bin` open through the ESP partition table (nvs, otadata, safeboot, app0). Single ESP8266 / ESP32 application images stay `data` by design (`mcu_images.py`: a bare image is the application as it stands; `firmware_meta` reads it) |
| MicroPython 1.29.0 (RP2040 `.uf2`, i.MX RT1020 `.uf2`, PYBV11 and NUCLEO_F767ZI `.dfu`, ESP32 `.bin`) | micropython.org | 0.4-1.8 MB | 8 s, no limits. uf2, DfuSe and the ESP partition table open; the members are raw Cortex-M images (`08000000.bin`, `RP2040-...@0x10000000.bin`), `data` until the named-leaf annotation (u9/engine) lands |
| Alpine 3.25.1 aarch64 `alpine-virt` ISO | dl-cdn.alpinelinux.org | 107 MB | before: GPT first, 105 MB "Gap1.img", carved gzip/squashfs, 3 limits on the gap (carve limit, start-only salvage cap, magicless search cap), 178 s. After `iso9660-hybrid`: opens as the ISO tree, 122 s, 5,809 nodes, no limits |
| Alpine 3.25.1 aarch64 Raspberry Pi `.img.gz` | dl-cdn.alpinelinux.org | 89 MB (gz), 136 MB | 301 s, 8,076 nodes, no limits/errors; 2 carve failures (finding 4). MBR, FAT, `modloop-rpi` squashfs, `initramfs-rpi`, 680 apk members opened. `data` leaves: terminfo and bkeymaps tables, apk signatures, firmware (`.zst` members opened, contents blobs), kmod indexes, VideoCore `bootcode.bin`, `fixup*.dat`, `start*.elf` pieces |
| Alpine 3.25.1 aarch64 `alpine-uboot` tar.gz | dl-cdn.alpinelinux.org | 514 MB | 589 s, 18,289 nodes, 0 errors, 0 unextracted. Tar with `boot/` (U-Boot FIT, 1,256 dtbs, 19 `fdt-fit`, Allwinner eGON 24, Rockchip idblock 12, Rockchip RKNS 2, Qualcomm MBN 6) and every apk (zstd firmware members 3,141). 3 limits `stream search stopped after 24 decodes` on small closed tables (a TZif file, two `bkeymap` files; the speculative stream search in `salvage/`, harmless but noisy) and 2 carve failures (a zlib-looking window inside the zstd-decoded `ql2900_fw.bin`: `invalid stored block lengths`). 4,728 `data` leaves are the same closed classes as above |

## Findings

| # | Region | Class | Disposition |
|---|---|---|---|
| 1 | Linux swap partition/file (`SWAPSPACE2` header) | missing format (named leaf) | added `real9r_swap.py` (`swap`) |
| 2 | ARM Linux `zImage` | missing format | added `real9r_zimage.py` (`arm-zimage`) |
| 3 | Hybrid ISO (`isohybrid`: MBR/GPT in front of an ISO 9660 volume): the partition table wins on priority, so the volume is an unnamed gap and every file inside comes out of the carver | engine arbitration, handler-level fix | added `real9r_isohybrid.py` (`iso9660-hybrid`, priority 80) |
| 4 | `start.elf` / `start4.elf` pieces of the Raspberry Pi VideoCore firmware: a `mam` probe accepts a window and the extractor then reports `Xpress-Huffman code is over-subscribed` (2 carve failures) | probe too weak (not mine: `mam` handler) | not changed; the `mam` probe could validate the Huffman table before it claims a match |
| 5 | kmod `modules.*.bin` indexes (magic `B0 07 F4 57`), `ld.so.cache` (`glibc-ld.so.cache1.1`), terminfo, console keymaps, linux-firmware blobs, `bootcode.bin` / `fixup.dat` | closed by design, same as `real6.md` | naming them needs the named-leaf annotation; a container handler would take the node out of `leaf_files()` |
| 6 | The decompressed 23.8 MB ARM kernel from the Yocto `zImage` (starts `bl`, banner `Linux version 6.18.59-yocto-standard` at 14.6 MB, no magic) | raw kernel, closed by design | a label needs the same named-leaf annotation; no strict probe exists for a plain 32-bit ARM `Image` |

## Added

### `extract/handlers/real9r_swap.py`: `swap`

Layout: Linux `include/linux/swap.h` (`union swap_header`), `mm/swapfile.c` (`read_swap_header`), util-linux `mkswap`.
The page ends with `SWAPSPACE2`; at byte 1024 `version` (1), `last_page`, `nr_badpages`, UUID, label. Page sizes 4, 8,
16, 64 KiB; the byte order is tried little- then big-endian. The probe needs version 1, `last_page >= 1`, at most
`(page - 10 - 1536) / 4` bad pages, and `(last_page + 1) * page` inside the file. It opens empty (`opened_empty`) with
page size, page count, byte order, UUID and label in `format_info`; the length is `(last_page + 1) * page`.
`S1SUSPEND` (hibernation image) and the version-0 `SWAP-SPACE` are not handled.
Verified on independent data: two areas written by `mkswap` (4 KiB and 64 KiB pages; `blkid -p` reports the same label
and UUID) and the real 46 MB swap partition of the Yocto wic (`last_page + 1` pages equal the partition size exactly).
Tests: `tests/test_real9_swap.py` (6 pass). Fuzz: `bench fuzz swap --seconds 120 --seed 1` (30,477 executions, one
seed from `fuzz_seeds`, 0 findings).

### `extract/handlers/real9r_zimage.py`: `arm-zimage`

Layout: `arch/arm/boot/compressed/head.S` and `Documentation/arch/arm/booting.rst`: magic `0x016f2818` at byte 0x24, the
little-endian `start` and `end` words at 0x28 and 0x2c, image length `end - start`. The payload is found by its own
header (gzip `1f 8b 08`, xz `fd 37 7a 58 5a 00`, first 24 candidates in the first MiB) and accepted only when the whole
stream decodes with its own check (gzip CRC-32 and size, xz checks). Members: `decompressor-stub.bin`, `Image`,
`tail.bin`. Payloads in other compressions (LZMA-alone, LZO, LZ4, zstd) are not read: the bytes after the table are
written as `zimage-body.bin` with a warning so the carver still looks at them. The decoded size is bounded by the
container's file room.
Verified on independent data: the two real `zImage` files of the Yocto beaglebone image: `Image` is 23,807,156 bytes
with the same SHA-256 as the 23.8 MB stream the carver found before (`bdcac1f7...`), `payload_bytes` 9,469,609 plus a
59-byte tail equal `end` exactly. The bomb path is tested with a direct call (8 MiB of zeros against a 1 MiB room).
Tests: `tests/test_real9_zimage.py` (7 pass). Fuzz: `bench fuzz arm-zimage --seconds 120 --seed 1` (13,419
executions, 2 seeds, 0 findings). Not verified on a real LZMA/xz zImage (the xz case is tested with Python's `lzma`).

### `extract/handlers/real9r_isohybrid.py`: `iso9660-hybrid`

A subclass of the `iso9660` handler (same extraction) that is claimed first (priority 80, GPT is 70) when the image has
an MBR or GPT in its system area and the ISO volume covers the file except at most 512 KiB (GPT backup header, cylinder
padding). The partition type goes to `format_info.hybrid_table`. An ISO with a large partition appended after the volume
is not claimed, so those partitions are kept. Verified on the real Alpine virt ISO (limits 3 -> 0, the tree opens) and on a
`xorriso -isohybrid-mbr -isohybrid-gpt-basdat` image (`tests/fixtures/real9/hybrid.iso.gz`; `pkg.txt` hash and the
`efi.img` size agree with the source tree). Tests: `tests/test_real9_isohybrid.py` (4 pass).
Not fuzzed separately: it only adds a probe in front of the existing `iso9660` probe and extractor.

## Not finished / not done

* Not scanned: AGL flutter/Qt qemuarm64 and raspberrypi5 images (the `.ext4.xz` sets are 0.7-0.9 GB compressed and
  expand to the 7-9 GB of round 8), ChromeOS Flex, Android Automotive OTA incrementals, Raspberry Pi OS and Jetson/NXP/TI
  SDK images (multi-gigabyte or behind a login), Zephyr / NuttX / RT-Thread (no prebuilt public images; the nearest
  public firmware are the MicroPython, Tasmota and WLED builds above).
* `Get-MpPreference` exclusions could not be read.

## Suggestions outside this lane's scope

* `extract/handlers/partitions.py` / `fs_b.py`: the hybrid-ISO case is better handled by arbitration in the engine (an
  ISO covering the whole file beats the partition table); `real9r_isohybrid.py` can be deleted if that is done.
* `mam` probe (3 bytes of magic): validate the Xpress-Huffman table in the probe.
* Named-leaf labels to add when the annotation exists: kmod index, `ld.so.cache`, terminfo, ARM zImage's raw `Image`,
  raw Cortex-M `.bin` (from `real8.md`).
