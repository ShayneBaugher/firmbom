# Lane soc3 (round 3): remaining SoC and RTOS images

Handlers: `src/firmbom/extract/handlers/soc3_*.py`. Fixtures and how each was made: `tests/fixtures/soc3/README.md`. Tests:
`tests/test_soc3_renesas.py`, `test_soc3_broadcom.py`, `test_soc3_realtek.py` (helpers in `test_soc3_util.py`).

## Census (what the plan listed, and where each stands)

| family | state | detail |
|---|---|---|
| Renesas R-Car SA0 / SA6 | **opened** (`soc3-rcar-sa0`, `soc3-rcar-sa6`) | TF-A `rcar_layout_create` tables; BL2 address/size and per-image source/partition/destination reported. Built with the tool's own recipe. Vendor loader package (signed BL2 certificates, `icumx`) not available: not verified on a vendor sample. |
| Broadcom BCM63xx image tag | **opened** (`soc3-bcm63xx-tag`) | 256-byte tag; header, image, kernel, rootfs CRC-32 recomputed; kernel / rootfs / CFE emitted. Verified on 3 real OpenWrt 22.03.7 bcm63xx images (kernel LZMA and squashfs then open through the engine) and on 3 images from OpenWrt's `imagetag` writer (kernel-first, root-first, with CFE). |
| Broadcom CFE, bootrom, NVRAM | closed | CFE has no magic or header of its own (it is plain MIPS code); the NVRAM block layout is only in Broadcom SDK sources not reachable here. Not named, to avoid guesses. bcm4908 and the cable-modem ProgramStore were covered earlier (`broadcom-programstore`). |
| Realtek WLAN firmware (rtlwifi, older rtw88) | **opened** (`soc3-rtlwifi-fw`) | 32-byte header validated by the length equation and BCD build date; header + RAM code emitted. 34 `rtlwifi` + 5 `rtw88` real files of Debian `firmware-realtek` 20250410-2. |
| Realtek Bluetooth epatch v1 / v2 | **opened** (`soc3-realtek-bt-patch`) | `Realtech` / `RTBTCore`; patches or sections and the extension tail emitted. 23 real files. |
| Realtek, other | closed | RTL8192SE, RTL8712 and RTL8822BE / rtw89 headers differ and have no public layout in the sources used; headerless Bluetooth blobs (`rtl8723a_fw`, `rtl8723bs_bt`) and `*_config.bin` have no structure to identify. RTL819x / RTL865x `cs6c`/`cr6c` flash images and `bootcode`: the writer (`cvimg`) is not in the public firmware-utils repository; closed. `rtl_nic` firmware (r8169 PHY patches) has no magic. |
| HiSilicon / Huawei UPDATE.APP | already opened | `huawei-update-app` in `boot_containers.py`; nothing added. HiSilicon IP-camera fastboot / `hi35xx` images: no public layout. |
| Amlogic | already opened | `amlogic-upgrade` (`aml_upgrade_package`) in `vendor_images.py`. BL2 / FIP `.img` variants and the multi-DTB container: no public layout reachable and no sample; not named. |
| NVIDIA Tegra (BCT, MB1/MB2, TOS) | closed | BCT has no magic (an AES-CMAC hash fills its first 16 bytes) and differs per chip; MB1/MB2/TOS are signed, vendor-format blobs. No sample was reachable (Debian `u-boot-tegra` holds plain U-Boot only). A probe could not tell a BCT from noise, so none was added. |
| Ambarella | already opened | `ambarella-partition`. |
| Sigmastar / Mstar, Novatek, Ingenic | closed | Boot headers are vendor SDK formats (Mstar `.bin` script headers, Novatek NTK, Ingenic boot-ROM headers) without a public specification or sample here. |
| Infineon AURIX (BMHD, `.hex`) / TC3xx HSM | closed | The Boot Mode Header exists (confirmation code 0xB359 behind a BMI half-word, start address, CRC and inverted CRC) but its field offsets and CRC range differ between TC2xx, TC3xx and TC4xx in the public references found (Infineon community posts, HighTec examples), and no real dump was available; guessing would risk a false "opened". Intel HEX / S-record files are handled by the generic readers. |
| TI UBL / C6000 | closed | The DaVinci UBL descriptor (`0xA1ACEDxx`) has no public layout reachable here; Davinci AIS and OMAP/Sitara headers are done (round 2). |
| INTEGRITY, VxWorks | closed | Kernels are ELF or raw RAM images with no container; VxWorks dosFs is opened (`vxworks_dosfs`); bootrom, image header and symbol table have no documented layout. The analysis side already names both. |
| QNX IFS | unchanged | `qnx-ifs` already reads startup header (both byte orders), zlib/LZO/UCL blocks and the image directory. No QNX build tools or XIP / compressed-startup sample was available to prove a corner case, so the module was not touched. |

## Checks

* Renesas tables are accepted only when the length is exact, the constants repeat and every other byte is zero (random data and
  truncated copies do not match; tested).
* BCM63xx: the header CRC is part of the probe, so a tag with a damaged field does not match; the image / rootfs / kernel CRCs are
  reported (`verified` / `mismatch`, mismatch warns and keeps the parts). A bare 256-byte tag is not re-opened.
* Realtek: exact length equation (WLAN) and in-bounds patches plus the closing signature (Bluetooth).

## Not verified on a real sample

Renesas SA0 / SA6 (tool-built only), BCM63xx root-first order and non-empty CFE (writer-built only; the real images were
kernel-first without a CFE part), Realtek Bluetooth v2 sections beyond the two seen in real files.

## Fuzzing

`python -m bench fuzz soc3-bcm63xx-tag --seconds 120 --seed 1 --out D:\firmbom-work\u3\dl\soc\fuzz` was started (see the final
report for its result). For all five handlers an in-process stand-in was also run: 6,000 mutated probe cases (byte flips,
truncations, extreme length words, splices) over every fixture: 0 exceptions; 120 mutated full scans: 0 exceptions, none over 20 s.

## Sources

Arm Trusted Firmware-A `tools/renesas/rcar_layout_create` (BSD-3-Clause); Linux `include/linux/bcm963xx_tag.h`, `drivers/net/wireless/realtek/rtlwifi/wifi.h`,
`drivers/bluetooth/btrtl.c` (GPL-2.0, layouts only); OpenWrt firmware-utils `imagetag` (reference writer); Debian `firmware-realtek`
20250410-2; OpenWrt 22.03.7 bcm63xx images (downloads.openwrt.org). Downloads are in `D:\firmbom-work\u3\dl\soc\`.
