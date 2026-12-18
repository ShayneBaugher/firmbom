# Round 11, lane u11/real: public images and small formats

Method as in `real10.md`: extraction-only runs (`Extractor.scan`, default `Limits`, isolated workers), one image at a
time, every `data` leaf, warning, limit and carve failure classified. Downloads under `D:\firmbom-work\u11\dl\real\`
(deleted after the scan).

## Added

* `uimage` (`handlers/boot.py`): a U-Boot legacy image that is only its 64-byte header (data size 0, data CRC 0, header
  CRC-32 agreeing) now opens as an empty member list (`opened_empty`) with the header facts, for any image type (kernel,
  ramdisk, multi, script). A zero size with a non-zero data CRC is still refused. The round-10 named leaf `uimage-empty`
  stays as a fallback but is no longer reached for a valid image; `tests/test_real10_named.py` was updated
  (`test_the_real_empty_uimage_is_opened_empty_since_round_11`). Tests: `tests/test_real11_uimage.py`.
* `handlers/real11_ardupilot.py`: `ardupilot-apj` and `ardupilot-abin`, from ArduPilot's own build scripts
  (https://github.com/ArduPilot/ardupilot: `uploader.py`, `make_abin.sh`).
  * `.apj`: JSON, `magic` `APJFWv1`, base64 + zlib `image`, `image_size`, optional `extf_image`. Identified at offset 0
    of an unidentified file (`zero_probe`, JSON parsed, magic within the first KiB, <= 64 MiB). The inflated image is
    emitted as `image.bin` only when its length equals `image_size` and the zlib stream ends exactly there (inflation
    is bounded at `image_size + 1`); otherwise nothing is emitted, a warning is recorded and the node is reported
    unextracted ("named but closed").
  * `.abin`: `git version: <id>\nMD5: <hex>\n--\n` + raw image; opened as `image.bin` only when the MD5 agrees.
  * Verified on real data: ArduCopter 4.x stable for CubeOrange (`.apj` 1.5 MB, `.abin` 1.6 MB, from
    firmware.ardupilot.org): both open, and the two packages give the byte-identical image (same SHA-256 of 1,645,228
    bytes, one decoded from zlib/base64, the other MD5-checked); ArduPlane ARKV6X and ArduRover `.apj` open as well.
    Not verified against a second tool (none public).
  * Tests: `tests/test_real11_ardupilot.py` (13, synthetic packages built in the test; the real ones are 1.4-1.6 MB).
    `bench fuzz` 60 s + 20 s each, no findings.

## Images scanned (OpenWrt 25.12.6, downloads.openwrt.org)

| Image | Size | Nodes | Result |
|---|---|---|---|
| mediatek/filogic abt_asr3000 squashfs sysupgrade `.itb` | 11 MB | 1,552 | 9 s, no limits/errors. FIT with a gzip kernel (+ carved initramfs cpio), squashfs root |
| mediatek/filogic abt_asr3000 `preloader.bin` | 230 KB | 6 | `mediatek-device` + `mediatek-gfh`; members (`device_header.bin`, `gfh_headers.bin`, `payload.bin`, `signature.bin`) are raw/closed |
| ramips/mt7621 adslr_g7 squashfs sysupgrade | 8.1 MB | 1,538 | 12 s. two uImages, LZMA kernel, squashfs |
| rockchip/armv8 nanopi-r2s squashfs sysupgrade `.img.gz` | 9 MB | 1,398 | 29 s. MBR, ext4 boot, FIT, squashfs; `arm64-image` named for the kernel |
| mvebu/cortexa53 espressobin squashfs sdcard `.img.gz` | 9.7 MB | 1,431 | 10 s. MBR, ext4, squashfs. Warning `partition at LBA 36864 extends past the image; truncated`: expected, the sdcard image holds only the squashfs and OpenWrt grows `rootfs_data` on first boot |

No limits, errors, carve failures or unextracted containers. Also scanned: ArduPilot `.apj` / `.abin` / `_with_bl.hex`
packages (above).

## Residual `data` leaves (classification)

| Region | Class | Disposition |
|---|---|---|
| MediaTek `mt7981_*.bin`, `mt7615_*.bin` firmware, `rtl_nic/*.fw`, inside-secure `eip197_minifw/*.bin` | closed by design | vendor firmware loaded into a device; no public layout (as in rounds 9, 10) |
| `modules.builtin.modinfo`, `regulatory.db` (named), 0-byte files | closed by design / named | as `real10.md` |
| the raw MIPS kernel (`MIPS_OpenWrt_Linux-6.12.112`, 11 MB, the LZMA payload of the uImage) | closed by design | a flat vmlinux with no header |
| preloader `payload.bin` (raw ARM code), `signature.bin` | closed by design | no header; the signature is a 32-byte digest |
| ArduPilot raw firmware `image.bin` (Cortex-M, SP `0x30000600`) and the `*_with_bl.hex` segment `seg_08000000.bin` | see finding 1 | the vector table would match `cortexm-image`, but the node is not named |

## Findings for the coordinator (outside this lane's scope)

1. **Named leaves are skipped for any file that has carved members.** `Engine._process` only attaches `named_leaf`
   when `not node.extracted`. A raw arm64 `Image` with an initramfs appended (the 13 MB `Image` of the espressobin and
   the `kernel-1.bin.out` of the filogic FIT: carved `@0xb9a650.cpio`) and an ArduPilot `image.bin` with a compressed
   stream inside (carved zlib) therefore stay unnamed even though `arm64-image` / `cortexm-image` both match the head
   (checked by calling `arm64_header` on the blob). Fix in `engine.py`: attach the name when the only members are
   carved ones (`meta["carved"]`), not only when nothing was extracted.
2. The `*_with_bl.hex` segment (bootloader + application at `0x08000000`) hits `stream search stopped after 24
   decodes` (and on Pixhawk1/ARKV6X `transform search stopped after 6 full passes`): harmless noise of the salvage
   search on a raw MCU image (the same as round 9 finding on small closed tables).
3. A handler that finds a package internally inconsistent (`ardupilot-*` with a bad check) leaves the node format as
   `data` with `unextracted: handler produced no entries` and the warning; there is no "named but closed" format
   label for a rejected package (the engine reports it under `unknown_regions` guesses).

## Not done

* Buildroot qemu images, Alpine/postmarketOS small images, Yocto other machines, Zephyr/MCUboot, PlatformIO: not
  scanned in this session (no small prebuilt public image located quickly; Zephyr and MCUboot publish sources).
* No fixtures committed: the ArduPilot packages are built in the tests (the real ones exceed the 300 KB fixture limit).
