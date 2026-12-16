# SoC boot and vendor image fixtures (lane `u2/soc`)

All sample files are unmodified copies of public firmware from Debian packages (downloaded 2026-12-15 from
`https://deb.debian.org/debian/pool/...`). Hashes are SHA-256 prefixes of the file.

## nxp/

Written by U-Boot's `mkimage` 2025.10 (Ubuntu 24.04 package `u-boot-tools 2025.10-0ubuntu0.24.04.4`, run in WSL) from
generated inputs: `spl.bin` (20,000 random bytes, Python `random.Random(5)`), `scfw.bin` (9,000), `atf.bin` (7,000) and
`uboot.bin` (31,000), drawn in that order from the same generator (`random.Random(5).randrange(256)`; the SHA-256 of each
is in `tests/test_soc_nxp.py`). The `.cfg` files are the exact configurations.

| fixture | command | notes |
|---|---|---|
| `imx6_sd.imx` | `mkimage -n imx6.cfg -T imximage -e 0x17800000 -d spl.bin imx6_sd.imx` | IVT v2 with a DCD (2 writes, 1 check) |
| `imx6_nor.imx` | `mkimage -n <cfg with only IMAGE_VERSION 2, BOOT_FROM nor> -T imximage -e 0x17800000 -d spl.bin` | no DCD; file shorter than the boot data length (builder omits the padding) |
| `imx8m_spl.bin` | `mkimage -n imx8m.cfg -T imx8mimage -e 0x7E1000 -d spl.bin imx8m_spl.bin` | i.MX8M loader, IVT 0x41, reserved empty CSF area |
| `imx8qx_container.bin` | `mkimage -n imx8qx.cfg -T imx8image -e 0x80020000 -d uboot.bin imx8qx_container.bin` | AHAB container, 4 image slots, SHA-384 |

`mkimage -l imx6_sd.imx` reports data size 24576, load address 0x177ff420, entry 0x17800000: the handler reports the same.
The AHAB image hashes are recomputed with `hashlib` and match those the writer stored.

## rockchip/

| fixture | origin |
|---|---|
| `firefly_idbloader_init_only.img` | the first 53,248 bytes (header + init part) of `usr/lib/u-boot/firefly-rk3399/idbloader.img` of Debian `u-boot-rockchip_2025.01-3+deb13u1_arm64.deb`. The init part equals the package's `u-boot-tpl.bin` (49,949 bytes; first four bytes excluded, the writer puts the chip tag there). The rest of the file (the SPL) is not committed because one of its strings trips the private-name guard; offline, the handler's `boot.bin` equalled `u-boot-spl.bin` (108,208 bytes, same exclusion) |
| `rk3399_loader_v1.20.119.bin` | a published RK3399 USB boot loader, `https://dl.radxa.com/rockpi4/images/loader/rk3399_loader_v1.20.119.bin` (SHA-256 starts `d38ed3ff`; the file's own CRC-32 verifies, which is the check) |
| `rk3399_sd.img`, `rk3399_spi.img`, `rk3568_rkns.img`, `rk3288_sd.img`, `rk3188_rc4_sd.img` | U-Boot `mkimage` 2025.10: `mkimage -n rk3399 -T rksd -d tpl.bin:spl.bin ...`, `-T rkspi` (same inputs), `mkimage -n rk3568 -T rksd -d tpl.bin:spl.bin ...` (RKNS), `mkimage -n rk3288 -T rksd -d spl.bin ...`, `mkimage -n rk3188 -T rksd -d spl.bin ...` (RC4 payload) |

`tpl.bin` = `82 00 00 14` + 8,000 bytes and `spl.bin` = `82 00 00 14` + 30,000 bytes of `random.Random(11).randrange(256)`; their SHA-256 (without the first four bytes) are in `tests/test_soc_rockchip.py`.
RKNS images were written by the independent U-Boot tool; the image hashes and the header hash in it are recomputed by the test.
The RC4 key is the 16-byte key printed in U-Boot `tools/rkcommon.c`.

## qcom/

Qualcomm secure-boot ELF images, from `firmware-qcom-soc_20250410-2_all.deb` (linux-firmware `qcom/`, redistributable
under its `LICENSE.qcom`):

| file | origin in the package | header version | size |
|---|---|---|---|
| `v3_zap.mbn` | `qcom/sdm845/a630_zap.mbn` | 3 (SHA-256 table, 40-byte header) | 14,256 |
| `v6_zap.mbn` | `qcom/qcm2290/a702_zap.mbn` | 6 (SHA-384 table, 168-byte header) | 13,804 |
| `v7_zap.mbn` | the 12,088-byte `*_zap.mbn` under `qcom/x1e80100/` | 7 (SHA-384 table, metadata blocks) | 12,088 |

The symlinks inside the package were resolved with `cp -rL` in WSL; the bytes are the package's. The independent check is
the hash table inside each image: every program segment digest equals SHA-256/384 computed over the segment bytes by
Python's `hashlib`, which only holds if the header layout is read correctly. The same check passes on all 65 ELF images
of the package (versions 3, 5, 6 and 7); see `docs/lanes/soc.md`.

## mediatek/

| fixture | origin |
|---|---|
| `preloader_emmc_mt7986.bin`, `preloader_spinand_mt7986.bin` | preloaders published with OpenWrt 24.10.0 (`https://downloads.openwrt.org/releases/24.10.0/targets/mediatek/filogic/`: `openwrt-24.10.0-mediatek-filogic-bananapi_bpi-r3-emmc-preloader.bin`, `...-bpi-r3-snand-preloader.bin`; GPL-2.0 U-Boot / MediaTek BL2 sources). The SHA-256 stored at the end of each GFH image equals the one recomputed by Python |
| `nor.bin`, `sdmmc_arm64.bin`, `snand_2k64.bin` | U-Boot `mkimage` 2025.10: `-T mtk_image -a 0x201000 -n "media=nor"`, `"media=sdmmc;arm64=1"`, `"media=snand;nandinfo=2k+64"`; input = 3,000 bytes of `random.Random(7).randrange(256)` (SHA-256 `1adcd999...`). `mkimage -l` reports the same media, load address, architecture, page and spare size |

## allwinner/

| fixture | origin |
|---|---|
| `debian_a64_sunxi_spl.bin` | `usr/lib/u-boot/a64-olinuxino/sunxi-spl.bin` of Debian `u-boot-sunxi` (32,768 bytes, GPL-2.0 U-Boot SPL; real eGON image with the device tree name in its header) |
| `egon_dt.bin`, `egon_env.bin`, `egon_riscv.bin` | U-Boot `mkimage` 2025.10 `-T sunxi_egon` (`-n sun50i-a64-demo` for the first, `-A riscv` for the third); input = 5,000 bytes of `random.Random(13).randrange(256)` padded with zeros to a multiple of 512 (SHA-256 `4eb2020f...`) |
| `toc0_demo.bin` | `mkimage -T sunxi_toc0 -A arm -a 0x20000`; firmware = 3,000 bytes of the same generator (SHA-256 `6f3826d6...`); the root and firmware keys are two throw-away 2048-bit RSA keys made with `openssl genrsa`, the private keys are not kept |

## ti/

| fixture | origin |
|---|---|
| `tiboot3_rom.bin`, `tiboot3_rom_sha256.bin`, `sysfw_cert.bin` | no TI-released image was available. Each is a DER certificate made by `openssl req -new -x509 -sha512` (or `-sha256`) from the config templates in U-Boot `tools/binman/btool/openssl.py` (`x509_cert_rom`, `x509_cert_sysfw`; extension arc 1.3.6.1.4.1.294.1.x), followed by the image it names: 4,000 bytes of `random.Random(21).randrange(256)` (SHA-256 `b93c816b...`) for the first two, 2,500 further bytes (`07383f51...`) for the system firmware one. The RSA key is a throw-away 2048-bit key that was not kept; subject `Demo boot certificate`, destination 0x41c00000 |
| `demo.ais` | U-Boot `mkimage -T aisimage -e 0xc1080000 -a 0xc1080000 -n ais.cfg` with a configuration of `PLL0 0x14 0x8`, `PSC 0x1`, `FILL 0x80000000 0x100 0x0 0x0`, `CRCON` and 3,000 bytes of `random.Random(31).randrange(256)` (SHA-256 `c42060d1...`); `mkimage -l` lists the same commands and the load address. mkimage also appends a second copy of the data behind the stream |

## qcom/ (flash descriptions)

`rawprogram0_demo.xml` and `patch0_demo.xml` are written by hand in the layout the QDL / edl tools read (invented partition labels and file names; the sector expressions such as `NUM_DISK_SECTORS-33.` and `CRC32(2,92)` are the ones those tools document). They are not copies of any vendor package.

## nxp/ (real Debian images)

| fixture | origin |
|---|---|
| `debian_wandboard_spl.imx` | `usr/lib/u-boot/wandboard/SPL` of Debian `u-boot-imx_2025.01-3+deb13u1_armhf.deb` (48,128 bytes; GPL-2.0 U-Boot SPL for i.MX6, IVT at the start, no DCD) |
| `debian_mx53loco_head.imx` | the first 100,000 bytes of `usr/lib/u-boot/mx53loco/u-boot-dtb.imx` of the same package (full file 519,168 bytes; carries a 424-byte DCD with 52 register writes); the cut is deliberate, the test expects the truncation warning |

## ti/ (real Debian images)

| fixture | origin |
|---|---|
| `debian_omap3_MLO.bin`, `debian_dra7xx_MLO_head.bin` | `usr/lib/u-boot/igep00x0/MLO` (whole, 61,437 bytes) and the first 100,000 bytes of `usr/lib/u-boot/dra7xx_evm/MLO` (186,839 bytes; cut because the rest holds a string that trips the private-name guard) of Debian `u-boot-omap_2025.01-3+deb13u1_armhf.deb` (GPL-2.0 U-Boot SPL with the OMAP configuration header; DRA7 is the Jacinto 6 family) |

## samsung/

| fixture | origin |
|---|---|
| `debian_arndale_spl.bin` | `usr/lib/u-boot/arndale/arndale-spl.bin` of Debian `u-boot-exynos_2025.01-3+deb13u1_armhf.deb` (14,336 bytes, Exynos5250 SPL; the last four bytes are the byte sum of the rest, 0x002788bc) |

## marvell/

`v1_spi.kwb`, `v1_uart.kwb`, `v0_nand.kwb`: U-Boot `mkimage` 2025.10 `-T kwbimage -a 0x00800000 -e 0x00800000 -n <cfg>` with `VERSION 1` / `BOOT_FROM spi` (two `DATA` register lines, `BAUDRATE 115200`), `VERSION 1` / `BOOT_FROM uart`, and `VERSION 0` / `BOOT_FROM nand` (`NAND_PAGE_SIZE 0x800`, two `DATA` lines); input = 6,000 bytes of `random.Random(41).randrange(256)` (SHA-256 `26439f2a...`). `mkimage -l` reports the same boot medium, version, data size and offset (56, 128 and 512 bytes), load and entry address.
