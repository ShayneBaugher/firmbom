# Lane soc (round 2): SoC boot images

Handlers are in `src/firmbom/extract/handlers/soc_*.py` (`soc_util.py` holds shared helpers and no handler). Every format
below opens through `ExtractContext`, names what it cannot read, and warns when a length, hash or signature does not hold
(the bytes are kept either way). Fixtures and their provenance: `tests/fixtures/soc/README.md`.

## What was added

| handler (name) | module | what it does | how it was verified |
|---|---|---|---|
| `qcom-mbn-elf`, `qcom-mbn` | `soc_qcom.py` | Qualcomm MBN: ELF with the hash segment (header v3/v5 40 bytes, v6 168 bytes, v7 with metadata blocks), flat 40-byte v3/v5. Emits ELF header, hash segment parts (header, hash table, signature, certificate chain, per-certificate DER with subject/issuer/SHA-256) and every program segment; recomputes every segment digest (SHA-256/384) | 65 real images of Debian `firmware-qcom-soc` (versions 3, 5, 6, 7): 805 digests verified, 0 mismatches; flat MBN only from constructed files |
| `nxp-imx-ivt`, `nxp-ahab` | `soc_nxp.py` | i.MX IVT images (DCD counts, boot data, CSF pointer, payload), AHAB containers (image table, hashes SHA-256/384/512 recomputed, signature block, DEK blob flagged encrypted, chained containers) | `mkimage` imximage / imx8mimage / imx8image output, `mkimage -l` equal; real Debian `u-boot-imx` SPL and a DCD image; AHAB v2 and DEK paths from built files only |
| `rockchip-idblock`, `rockchip-rkns`, `rockchip-boot` | `soc_rockchip.py` | ID block v1 (RC4 header, SPI layout, RC4 payload), RKNS v2 (image table, SHA-256/512 per image, header hash), BOOT/LDR loader files (CRC-32, RC4 entries) | Debian `idbloader.img` init part equals `u-boot-tpl.bin`; Radxa-published RK3399 loader's own CRC verifies; `mkimage rksd/rkspi` for RK3399/RK3568/RK3288/RK3188 |
| `mediatek-gfh`, `mediatek-device`, `mediatek-scatter` | `soc_mediatek.py` | GFH images (header chain, BROM_CFG, security config, SHA-256 trailer recomputed), eMMC/NOR/SD/SPI-NAND/SNFI device headers, SP Flash Tool scatter files (partition table) | OpenWrt 24.10 MT7986/MT7988 preloaders (eMMC, NOR, SPI-NAND; SHA-256 verified), `mkimage mtk_image`; scatter from constructed files |
| `allwinner-egon`, `allwinner-toc0` | `soc_allwinner.py` | eGON boot0/SPL (word-sum check, SPL header version, DT name), TOC0 secure container: key item, certificate, firmware; recomputes key-item signature (root key it contains), certificate signature (firmware key), firmware digest | Debian `u-boot-sunxi` A64 SPL; `mkimage sunxi_egon` (ARM and RISC-V) and `sunxi_toc0` with throw-away RSA keys |
| `ti-k3-boot`, `ti-ais`, `ti-omap-ch` | `soc_ti.py` | K3 X.509 boot certificates (TI extensions, image hash and RSA self-signature recomputed), Davinci AIS command stream (sections extracted), OMAP/Sitara/DRA7 `MLO` (CH header + GP header) | MLO: real Debian `u-boot-omap` files; AIS: `mkimage aisimage`; K3: certificates made with `openssl` from the U-Boot templates (no TI image available) |
| `samsung-exynos-spl` | `soc_samsung.py` | Exynos5 SPL identified by its byte-sum footer | one real SPL (Debian `u-boot-exynos`, Arndale) |
| `marvell-kwbimage` | `soc_marvell.py` | MVEBU boot image v0 (Kirkwood/Dove) and v1 (Armada): main header, optional headers (register/binary/secure) saved, header 8-bit sum and payload 32-bit sum recomputed | `mkimage kwbimage` v0 NAND, v1 SPI and UART output only |
| `qcom-flash-xml` | `soc_qcom_flash.py` | Firehose `rawprogram*.xml` / `patch*.xml`: partition and fix-up tables, file names, sparse flags | hand-built files in the layout QDL/edl read; no vendor package available |

## Checks that prove consistency, not trust

Where a signature or certificate is "verified" the file was checked against the public key it carries (Qualcomm chains are
split and named, not validated against a Qualcomm root; Allwinner TOC0 and TI K3 are self-signed by construction). The
reported key hashes (`allwinner_root_key_sha256`, `ti_pubkey_sha256`) are for the reader to compare with the fused key.

## What stays closed, and why

* **Qualcomm**: XBL/SBL/TZ payload internals (compressed or encrypted by the vendor), QCN (NV item backup, no layout in the
  sources used), `aboot`/LK image headers beyond what the ELF MBN carries, NON-HLOS FAT (already a generic FAT image).
  Sparse chunks are the Android sparse format, handled by the filesystem lanes.
* **NXP**: HAB signatures are named (CSF emitted) not validated; AHAB DEK-encrypted images are saved opaque; `flash.bin`
  v1 containers are covered by the AHAB handler only where the tag/version bytes match.
* **MediaTek**: HSM 2.0 NAND headers, MT7621 NAND SPL header, `.pgpt` and the vendor LK partition header (`0x58881688`) are
  not read; the existing `mtk-image` handler (512-byte header) is untouched.
* **NVIDIA Tegra (BCT, MB1/MB2, TOS)**, **Renesas R-Car (SA0 / loader)**, **Broadcom**, **HiSilicon**, **Realtek**,
  **Amlogic BL2**, **Exynos BL1/BL2 variants other than the Exynos5 footer one**, **INTEGRITY**,
  **VxWorks**: not implemented. No real sample was reachable (the Debian `u-boot-tegra` package holds only plain U-Boot) and
  the layouts are version-specific and undocumented in the sources used; guessing them would produce false "opened"
  answers. The analysis side (`analyze/detectors/soc_boot.py`) still names several of them.
* **QNX IFS**: `qnx.py` already decodes the startup header, the image directory and zlib/LZO/UCL-compressed blocks (tests
  `test_qnx_*`); this lane did not change it.
* The Rockchip `boot_merger` tool was downloaded and deleted without being run (the permission classifier refused to run a
  downloaded binary); the loader check uses a published loader instead.

## Not verified on a real sample

Flat MBN (v3/v5 without ELF), AHAB v2 and DEK paths, RKNS (only `mkimage` output), Marvell kwbimage (only `mkimage` output; secure header signatures not checked), TI K3 certificates (built from the
U-Boot templates), Firehose XML (hand built), MediaTek scatter files (hand built), HS-signed Allwinner images other than the
`mkimage` ones, Exynos variants.

## Fuzzing

`python -m bench fuzz <handler> --seconds 60 --seed 1 --out D:\firmbom-work\u2\dl\soc\fuzz` was run for `qcom-mbn-elf` (0
findings, 3,128 matched inputs), `mediatek-device` (2 findings: a short file made `struct.unpack_from` fail in the probe, fixed,
both inputs are regression cases in `tests/test_soc_mediatek.py`) and `mediatek-gfh`, `allwinner-egon` (0 findings). Every run
first rebuilds the shared corpus-G seed index (about 9 minutes when the magic set differs from the last run's, which other
lanes' runs change), so the remaining handlers were fuzzed with an in-process stand-in instead: 6,560 mutated cases (byte
flips, truncations, extreme 16/32-bit field values, spliced bytes) over every fixture of the lane, each probed by all 18 soc
handlers and every eighth also scanned with the real `Extractor`: 0 exceptions, 0 cases over 20 s. The two runs of `nxp-ahab` and
`allwinner-toc0` that were started with `bench fuzz` were stopped before their seed index finished (no result).
## Sources

Debian packages `firmware-qcom-soc_20250410-2`, `u-boot-imx`, `u-boot-omap`, `u-boot-exynos`, `u-boot-sunxi`,
`u-boot-rockchip` (2025.01-3+deb13u1); OpenWrt 24.10.0 MediaTek preloaders; Radxa's RK3399 loader; U-Boot v2025.01 and
2025.10 sources (`tools/mkimage` types, `mtk_image.[ch]`, `aisimage.[ch]`, `sunxi_*`, `rkcommon.c`, `openssl.py`); rkdeveloptool
sources for the Rockchip loader layout.
