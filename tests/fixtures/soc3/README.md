# SoC fixtures, round 3 (lane `u3/soc`)

Every file was written by the format's own public tool, run in WSL (Ubuntu 24.04, `gcc 13.3`, `aarch64-linux-gnu-*` 13.3),
not by firmbom. No vendor image is included.

## Renesas R-Car (`soc3_renesas.py`)

Built from the unmodified Arm Trusted Firmware-A sources `tools/renesas/rcar_layout_create/{sa0.c,sa6.c,sa0.ld.S,sa6.ld.S}`
(master, downloaded 2026-12-16 from github.com/ARM-software/arm-trusted-firmware), with the commands of that directory's
makefile (`$V` is the value of the flag):

```
aarch64-linux-gnu-gcc -DRCAR_SA0_SIZE=$V -c -o sa0.o sa0.c
aarch64-linux-gnu-ld sa0.o -nostdlib -static --build-id=none -T sa0.ld.S -o sa0.elf
aarch64-linux-gnu-objcopy -O binary --adjust-vma=0xE6312000 sa0.elf bootparam_sa0_size$V.bin
(same with sa6.c, -DRCAR_SA6_TYPE=$V, cert_header_sa6_type$V.bin)
```

| fixture | flag | size |
|---|---|---|
| `bootparam_sa0_size1.bin` | RCAR_SA0_SIZE=1 (H3/M3/M3N, BL2 170 KiB) | 3688 |
| `bootparam_sa0_size0.bin` | RCAR_SA0_SIZE=0 (E3/D3, BL2 80 KiB) | 3688 |
| `cert_header_sa6_type0.bin` | RCAR_SA6_TYPE=0 (HyperFlash) | 20072 |
| `cert_header_sa6_type1.bin` | RCAR_SA6_TYPE=1 (eMMC) | 20072 |

## Broadcom BCM63xx tag (`soc3_broadcom.py`)

Written by OpenWrt's `imagetag` (firmware-utils, `src/imagetag.c`, `imagetag_cmdline.c`, `bcm_tag.h`, master, GPL-2.0) built
with `gcc -O1 -I. -o imagetag imagetag.c imagetag_cmdline.c crcshim.c`. The eCos CRC routine `cyg_crc32_accumulate` is not in
that repository, so a 4-line reflected CRC-32 (poly 0xEDB88320, caller-supplied start, no final xor) stands in for it; the
same CRC convention was confirmed independently on three real OpenWrt 22.03.7 bcm63xx images (not committed, 5-6 MB).
Inputs (Python `random.Random(seed)`, one `randrange(256)` per byte): `kernel.bin` = 8192 bytes (seed 12), `rootfs.bin` =
`b"hsqs"` + 12284 bytes (seed 11), `cfe.bin` = 4096 bytes (seed 13). Common options: `-b 96358VW -c 6358 -l 0x80a00000
-e 0x80a00000`.

| fixture | command (besides the common options) |
|---|---|
| `tag_kernel_first.bin` | `imagetag -i kernel.bin -f rootfs.bin -o ...` |
| `tag_root_first.bin` | same plus `--root-first` |
| `tag_cfe.bin` | same plus `--cfe cfe.bin` |

## Realtek firmware (`soc3_realtek.py`)

Unmodified copies of files from the Debian package `firmware-realtek_20250410-2_all.deb` (downloaded 2026-12-16 from
`https://deb.debian.org/debian/pool/non-free-firmware/f/firmware-nonfree/`; the files are redistributable Realtek
firmware under the licence shipped in the package). Package path in brackets.

| fixture | package path | kind |
|---|---|---|
| `rtl8188eufw.bin` | `rtlwifi/rtl8188eufw.bin` | WLAN firmware, 32-byte header |
| `rtl8723befw.bin` | `rtlwifi/rtl8723befw.bin` | WLAN firmware |
| `rtl8192cufw_A.bin` | `rtlwifi/rtl8192cufw_A.bin` | WLAN firmware |
| `rtl8723b_fw.bin` | `rtl_bt/rtl8723b_fw.bin` | Bluetooth epatch v1, 2 patches |
| `rtl8723cs_xx_fw.bin` | `rtl_bt/rtl8723cs_xx_fw.bin` | Bluetooth epatch v1, 2 patches |
| `rtl8851bu_fw.bin` | `rtl_bt/rtl8851bu_fw.bin` | Bluetooth epatch v2 (`RTBTCore`), 2 sections |