# cypress-43455 — cyfmac43455-sdio-standard.bin

ARM Cortex-R4 RAM image (609309 bytes) for the CYW43455 FullMAC SDIO dongle, ROM-linked ("roml": large parts of the firmware live in chip ROM and are not in this file).

## Components

- **cyw43455-firmware 7.45.265** (third-party, firmware-blob). Trailer at off 0x94afa:
  `43455c0-roml/43455_sdio-pno-aoe-pktfilter-pktctx-wfds-mfp-dfsradar-wowlpf-noclminc-clm_min-obss-obssdump-swdiv-gtkoe-roamprof-txbf-ve-extsae-dpp-sr-okc-bpd Version: 7.45.265 (28bca26 CY) CRC: 68bafb8c Date: Tue 2023-08-29 01:51:02 PDT Ucode Ver: 1043.2170 FWID 01-b677b91b`, followed by `DVID 01-16dd0023`. Also `7.45.265 (28bca26 CY)` at 0x5ae9a and format `wl%d: %s %s version %s FWID 01-%x`.
  Embedded inside the same blob (not separate upstream projects): Broadcom/Cypress HND RTE RTOS (`hndrte_add_isr`, `wl_rte_iovars`), sdpcmd bus driver, wl/wlc MAC, AC-PHY, d11 microcode 1043.2170, CLM regulatory data (`CLM DATA`, `9.10.136`, ClmCompiler `1.29.4`, `ClmImport: 1.36.3`, `Broadcom-0.0`).

Third-party checks that came up negative: no wpa_supplicant/hostapd identifiers (no "Jouni Malinen", `wpa_sm_*`, `hostapd`); WPA/RSN handling is Broadcom's own (`wlc_wpa_*`, `wlc_auth_*`, idsup/OKC/GTK offload), and SAE is external (`extsae`, `sae_external_auth_timeout` — done by the host supplicant). No ThreadX/FreeRTOS banners; the RTOS is Broadcom's hndrte. No crypto-library banners.

## Medium-confidence items
None.
