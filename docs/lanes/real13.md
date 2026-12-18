# Round 13, lane u13/real: named leaves, split images and public images

Method as in `real12.md`: extraction-only runs (`Extractor.scan`, default `Limits`, isolated workers), one image at a time,
every `data` leaf, warning, limit and carve failure classified. Downloads under `D:\firmbom-work\u13\dl\real\` (deleted
after the scan). Named leaves are `Handler.named_leaf` (the node stays `data`, `meta.named_leaf` carries the name and facts).

## Added

* `handlers/real13_named.py` - named leaves, each checked against a checksum, an exact length or a validated inner layout:

  | name | what | strictness | verified on |
  |---|---|---|---|
  | `rp2350-image` | Raspberry Pi RP2350 image with a picobin block loop (RP2350 datasheet, "Metadata Blocks") | start marker in the first 4 KiB, items sized exactly, last item states the total, link and end marker, every block along the links checks and the loop closes on the first block | Meshtastic 2.7.26 `firmware-pico2` and `firmware-pico2w` UF2 images (the member `RP2350_ARM_S-e48bff59@0x10000000.bin`: IMAGE_DEF block + ignored block) |
  | `esp-nvs` | ESP-IDF NVS partition | every page header CRC-32, every written entry CRC-32, string/blob data CRC-32, entry-state bitmap, page sequence numbers distinct | image built by Espressif's own `esp-idf-nvs-partition-gen` (V2, string, u32, u8, blob). Not verified on a flash dump with real device state (the Meshtastic NVS partitions are erased) |
  | `esp-otadata` | ESP-IDF otadata (two sectors) | entry CRC-32 of `ota_seq`, state in the known set, 4,064 erased bytes behind each entry | the real partition of a Meshtastic ESP32-C3 factory image |
  | `esp-ptable-file` | a bare ESP-IDF partition table file | the existing entry rules + the MD5 entry checked against the entries, erased flash after | the real table of the same image (MD5 agrees). Before: the file stayed `data` because `esp-partition-table` needs an app image to anchor |
  | `tzif` | time zone file (RFC 9636) | v1 and v2+ headers add up to the file; footer closed by a newline | 1,197 of 1,197 files of Alpine `tzdata` and `tzdata-right` (leap seconds) |
  | `kbd-bkeymap` | `loadkeys -b` binary keymap | `bkeymap`, 256 flags in {0,1}, size exactly 263 + 256 x flags | 581 of 581 Alpine `kbd-bkeymaps` files |
  | `blank-fill` | a file of one repeated byte, 0xFF or 0x00, 256 bytes or more | the whole file | the Meshtastic NVS partitions (erased) |

* `handlers/real13_ath.py` - `ath10k-firmware` (`firmware-N.bin`: `QCA-ATH10K`, element chain closes on the end of file) and
  `ath-board` (`board-2.bin` of ath10k, ath11k and ath12k: top-level and nested element chains close exactly, every board has
  one name). Layouts from the drivers' `core.c` (see the module docstring). Also `amdgpu-ucode` (AMD GPU microcode: the 32-byte common firmware header of `amdgpu_ucode.h`; `size_bytes` = file size and the array ends exactly at the end; its CRC-32 field is recorded, not checked, because what it covers differs between firmware types; 11 of 11 real linux-firmware files agree). Verified on linux-firmware ath10k QCA4019
  `board-2.bin` (156 boards) and `firmware-5.bin` (QCA4019, QCA9984), ath11k IPQ8074 `board-2.bin`, and the OpenWrt
  25.12.6 ipq807x copy; the old ath10k QCA988X `board.bin` (2,116 bytes, raw calibration data, no header) is correctly
  left alone.
* `handlers/real13_nrfdfu.py` - `nordic-dfu` (a `zip` subclass, format `zip`): a Nordic legacy DFU package (manifest with
  `init_packet_data`). The init packet `.dat` (`device type, revision, application version, softdevice list, CRC-16`) is
  joined to the `.bin` of the same manifest entry; the CRC-16 (CCITT, init 0xFFFF) of the `.bin` is compared. The `.dat`
  member carries `meta.named_leaf` (`nordic-dfu-init`, with `crc16_verified` and `crc16_of`), the `.bin` member
  `meta.nordic_dfu`; a mismatch is a warning. Verified on the real Meshtastic nRF52840 OTA zip (CRC `0x6791` agrees) and on a
  package built by `adafruit-nrfutil` 0.5.3. `bench fuzz nordic-dfu` 90 s x 2 seeds (44,000 executions each) no finding after
  fixing the four the first run found (renamed local headers, encrypted and unsupported-method members; all in the second
  read of members). Not done: SDK 12+ "secure DFU" packages (protobuf init packets): they stay plain zips. A bare `.dat`
  next to a `.bin` in a directory is not joined (the sibling hook only reaches top-level inputs and the engine's member
  hook list is outside this lane).
* `handlers/real13_mdtset.py` - `join_entries(entries, blob_path, store, max_bytes)`, a member hook in the shape of
  `eng11_btrfsset.join_entries`: for every `X.mdt` (Qualcomm ELF header segment + hash segment) with all of its `X.bNN`
  segment files present with the sizes the program headers state, it writes `X.mbn`, the ELF with every segment at its file
  offset; the existing `qcom-mbn-elf` handler then reads it and compares every segment with the hash table. Verified on the
  real OpenWrt 25.12.6 ipq807x `q6_fw` (7 segments, 5.1 MB) and `m3_fw` sets: **`qcom_hash_check: verified`** for all
  program segments (before: "not checked (split image)", and the `q6_fw.b02..b08` files stayed `data`). **Needs one line in
  `Engine._sibling_entries` (outside this lane): add `("qcom mdt set", real13_mdtset.join_entries)` to the tuple and the
  import.** Until then the module does nothing in a scan. Tests `tests/test_real13_mdtset.py` (6, built by cutting the three
  real fixture images of `fixtures/soc/qcom` the way the splitter does, joining and re-reading with `qcom-mbn-elf`).

Tests: `tests/test_real13_named.py` (40 with the ratchet and architecture tests), `tests/test_real13_ath.py` (5),
`tests/test_real13_mdtset.py` (6). Fixtures `tests/fixtures/real13/` (about 280 KB; `README.md` says how each was made).
`bench fuzz` was run for `nordic-dfu` only (named leaves have no magic; the harness would rebuild the corpus magic index,
as in `real12.md`); the named leaves are covered by 20,000-input bit-flip loops and truncation tests instead.

## Images scanned (all default `Limits`, no errors unless stated)

| Image | Size | Nodes | Result |
|---|---|---|---|
| OpenWrt 25.12.6 qualcommax/ipq807x aliyun_ap8220 squashfs factory `.ubi` | 14 MB | 1,698 | 17 s. The `q6_fw`/`m3_fw` MDT sets (see above), ath11k `board-2.bin` now `ath-board` |
| ath79/generic 8dev_carambola2 squashfs sysupgrade | 7.8 MB | 1,534 | 17 s. uImage + LZMA, squashfs. Residue: raw MIPS kernel, modinfo |
| lantiq/xrx200 avm_fritz3370-rev2-hynix squashfs sysupgrade | 11 MB | 1,635 | 16 s. tar, `eva-kernel`, squashfs. Warning: a bsdiff patch whose base is not in the image (expected, `lib/firmware/*.bspatch`) |
| realtek/rtl838x apresia_aplgs120gtss squashfs factory_image1 | 6.5 MB | 1,206 | 13 s, with findings: see below |
| ipq40xx/generic 8dev_jalapeno squashfs factory `.ubi` | 12 MB | 1,550 | 18 s. UBI, FIT, two squashfs. Residue: raw ARM kernel, ath10k `board-2.bin` / `firmware-5.bin` (now named) |
| mediatek/mt7622 bananapi_bpi-r64 squashfs sysupgrade `.itb` | 12 MB | 1,686 | 19 s. FIT, `arm64-image` named, squashfs. Residue: MediaTek `mt7622_*.bin` firmware |
| Yocto 6.1.1 core-image-minimal-beaglebone-yocto `.wic.zst` | 23.8 MB (zstd) | 755 | 16 s. MBR, FAT (MLO, u-boot.img, zImage), ext4 root. Residue: raw ARM kernel and `decompressor-stub.bin`, MLO payload, U-Boot `firmware-1.bin` |
| Yocto 6.1.1 core-image-minimal-genericx86-64 `.wic.zst` | 40 MB (zstd) | 1,425 | 35 s. GPT, FAT, ext4, 4 `linux-bzimage`, kmod indexes named. Residue: `modules.builtin.modinfo` |
| Alpine 3.25 riscv64 standard ISO | 89 MB | 6,741 | 74 s. iso9660, squashfs modloop, initramfs; see classification |
| Alpine 3.25.1 aarch64 `rpi` tar.gz | 84 MB | 8,145 | 256 s, no errors. tar, apks, modloop squashfs, initramfs cpio, 680 gzip, 451 zstd, 418 dtb. 599 TZif and 581 bkeymap files named; residue: Broadcom/Intel/Realtek firmware, Raspberry Pi VideoCore `fixup*.dat`, `*.clm_blob`, modinfo |
| Meshtastic 2.7.26 rp2350 / esp32c3 / nrf52840 zips | 1.6 / 5 / 46 MB | - | named leaves checked on them (above) |

Images not found small enough: AUTOSAR / Adaptive public demo images and QNX / RTOS demo images (QNX publishes
SDP images only behind a licence; AUTOSAR demos are source trees); Fedora small artifacts (smallest bootable is above the
1.5 GB cap).

## Residual `data` leaves (classification)

| Region | Class | Disposition |
|---|---|---|
| ARM / MIPS / PowerPC raw kernels, `decompressor-stub.bin`, `MLO` / U-Boot payloads | closed by design | flat machine code without a header |
| `modules.builtin.modinfo` | closed by design | NUL-separated strings |
| AMD `amdgpu` microcode now named (`amdgpu-ucode`); the older `radeon/*.bin` (headerless), Broadcom `brcmfmac*`, `rtl_nic/*.fw`, MediaTek, Lantiq `xrx200_*`, `xcpe_*` DSL | closed by design (see below for AMD) | vendor firmware loaded into a device |
| Alpine `*.bmap` (kbd), `zoneinfo/*` (TZif) | now named (`kbd-bkeymap`, `tzif`) | |
| ath10k / ath11k `board-2.bin`, `firmware-5.bin` | now named | |
| ESP `otadata.bin`, bare partition tables | now named; `nvs.bin` named when it holds data, `blank-fill` when erased | |
| RP2350 `.uf2` members | now named (`rp2350-image`) | |
| Nordic DFU `.dat` in OTA zips | now named when the zip is a legacy package | |
| Qualcomm `q6_fw.bNN` segments | joined by `real13_mdtset` once the engine hook is wired | |
| Raspberry Pi VideoCore `fixup.dat` / `fixup4.dat` | closed by design | GPU firmware, no public layout |
| Broadcom `*.clm_blob` (`brcmfmac`) | not named | regulatory blob, no public layout; `*.hcd` patch files: raw HCI commands |
| `boot.catalog` (El Torito, 2,048 bytes) | not named | the ISO reader opens the image; the catalog is its own boot record |

## Findings for the coordinator

1. **Engine wiring for `real13_mdtset`** (see above): one tuple entry in `Engine._sibling_entries`.
2. **Realtek / Apresia `factory_image1.bin`** (OpenWrt realtek/rtl838x, 6.5 MB): the whole file stays `data` with carved
   members. Layout seen: a 0x40-byte header (board string `APLGS120GTSS`), a uImage-shaped header at 0x40 whose magic is
   `0x12345000` (not `0x27051956`), data size 3,852,001, then a gzip kernel, squashfs at `0x3b0080`, and a trailer
   `0xdeadc0de` + `OpenWrt`. The carver reads a uImage at 0x40 with "data CRC mismatch" and a gzip that "ended before its
   trailer"; no public layout of this vendor wrapper was found, so it is not named.
3. **Two ncurses terminfo files stay data**: etc/terminfo/t/terminology-0.6.1 and 	erminology-1.0.0 (Alpine 
curses-terminfo-base, 2,450 and 3,183 bytes). 	erminfo_header accepts both when called on them (extended block checked to the last byte), but in a scan each has a @0x0.byteswap member from the salvage transform search, so the engine does not attach the name (Engine._process names a leaf with only carved members). A byteswap of a file that a named leaf already identifies should not count as a member (engine / salvage scope).
4. The same salvage-search noise as `real12.md` finding 2 (`stream search stopped after 24 decodes`) fires on thousands of
   small decompressed files of the Alpine images (`tzdata`, `bkeymaps`): the new `tzif` / `kbd-bkeymap` names do not stop it
   because the search runs before the named leaf is attached. A cheap reject for files a named leaf identifies would remove
   it.
