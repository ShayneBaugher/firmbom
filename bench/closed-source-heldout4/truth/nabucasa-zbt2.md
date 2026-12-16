# Ground truth: nabucasa-zbt2

- Product: Nabu Casa Home Assistant Connect ZBT-2 (Silicon Labs EFR32MG24A420F1536IM40, Cortex-M33) Zigbee NCP firmware zbt2_zigbee_ncp_7.5.1.0_None.gbl, release v2026.02.23
- Layout: zbt2_zigbee_ncp_7.5.1.0_None.gbl is a Silicon Labs GBL3 container, unencrypted and unsigned: HEADER tag (GBL v3) at 0x0, APPLICATION tag at 0x10 (app type 1, version 1, product id f45e0317d584ada47dda6c95112f24fa), one uncompressed program-data tag (0xFD0303FD) at 0x34 whose payload (263788 bytes) is written to flash 0x08006000 (Cortex-M vector table, initial SP 0x20001000) and starts at file offset 0x40, a METADATA tag at 0x406ac (JSON: ezsp_version 7.5.1.0, sdk_version 4.5.0, fw_type zigbee_ncp, baudrate 460800) and an END tag at 0x4073f. Bare-metal (no RTOS): a single Silicon Labs Gecko SDK Zigbee NCP application. Files are image.bin#offset, image.bin being the .gbl file byte for byte (flash address = 0x08006000 + offset - 0x40).
- Source: https://github.com/NabuCasa/silabs-firmware-builder/releases/download/v2026.02.23/zbt2_zigbee_ncp_7.5.1.0_None.gbl (264012 bytes)
- Code is bare-metal Silicon Labs Gecko SDK: no FreeRTOS/Micrium task names, no software AES/SHA tables (crypto is done by the EFR32 Secure Engine through the PSA Crypto API).

Summary: 4 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### nabucasa-zbt2-zigbee-ncp @ 7.5.1.0  (vendor, firmware, confidence high)
- Files: `image.bin#0x3da76`, `image.bin#0x3e0a4`, `image.bin#0x406b4`
- Version basis: build-info strings at 0x3da76: '20260224005837', 'EFR32MG24A420F1536IM40', 'Nabu Casa', 'Home Assistant Connect ZBT-2'; Silicon Labs ApplicationProperties_t (magic 13b779fa...) at 0x3e0a4 with product id f45e0317d584ada47dda6c95112f24fa; GBL metadata JSON at 0x406b4 (fw_type zigbee_ncp, ezsp_version 7.5.1.0); file name zbt2_zigbee_ncp_7.5.1.0
- Note: Nabu Casa's NCP build (project configuration, board/USB-serial settings and manifest) around the Silicon Labs stack; the version is the EZSP/EmberZNet version the release is named after.

### silabs-gecko-sdk @ 4.5.0  (third-party, static, confidence high)
- Files: `image.bin#0x3d458`, `image.bin#0x3d648`, `image.bin#0x3d699`, `image.bin#0x3e654`, `image.bin#0x406b4`
- Version basis: build paths '/src/gecko_sdk_4.5.0/platform/service/legacy_ncp_ash/src/ash-ncp.c' (0x3d458), '/src/gecko_sdk_4.5.0/platform/service/token_manager/src/sl_token_manufacturing.c', '/src/gecko_sdk_4.5.0/platform/service/legacy_hal/src/base-replacement.c', '/src/gecko_sdk_4.5.0/platform/service/token_manager/src/sl_token_manager.c'; GBL metadata 'sdk_version': '4.5.0'
- Note: Platform layer (legacy HAL, token manager, ASH NCP, Secure Engine manager, emlib, Cortex-M fault diagnostics with the EFR32MG24 IRQ name table at 0x3e8fa).

### emberznet @ 7.5.1.0  (third-party, static, confidence high)
- Files: `image.bin#0x3d5b6`, `image.bin#0x3d5bc`, `image.bin#0x3e05c`, `image.bin#0x3e7ae`, `image.bin#0x3f224`, `image.bin#0x39002`
- Version basis: EmberVersion struct at 0x3d5b4: build 0x0000, major 7, minor 5, patch 1, special 0, type 0xAA (EMBER_VERSION_TYPE_GA) at 0x3d5b6, directly before the stack's file-name table; GBL metadata 'ezsp_version': '7.5.1.0'; stack paths '/src/gecko_sdk_4.5.0/protocol/zigbee/app/em260/serial-interface-uart.c', '.../protocol/zigbee/stack/zigbee/aps-keys-full.c', '.../protocol/zigbee/stack/security/zigbee-security-manager-no-vault.c', '.../protocol/zigbee/app/framework/common/zigbee_app_framework_common.c'; stack source names route-table.c, association.c, child-handling-r22.c, zigbee-upper-mac.c, neighbor.c; Zigbee HA link key 'ZigBeeAlliance09'

### silabs-rail @ not stated in image  (third-party, static, confidence high)
- Files: `image.bin#0x39232`, `image.bin#0x3dfec`
- Version basis: assert module name 'librail.a' at 0x39232 and 802.15.4 RAIL MAC glue 'lower-mac-rail-802.15.4.c' at 0x3dfec; no RAIL version string or decodable version struct was found

### mbedtls @ not stated in image  (third-party, static, confidence medium)
- Files: `image.bin#0x1d698`, `image.bin#0x2ee1c`, `image.bin#0x3f224`
- Version basis: PSA Crypto API algorithm identifiers in literal pools: PSA_ALG_CTR 0x04c01000 + PSA_ALG_ECB_NO_PADDING 0x04404400 at 0x1d698/0x1d8a4, PSA_ALG_ECB_NO_PADDING + PSA_ALG_CCM_STAR_NO_TAG 0x04c01300 at 0x2ee1c; 'zigbee-security-manager-no-vault.c' (the Zigbee security manager that calls PSA Crypto). The Gecko SDK's PSA Crypto core is Mbed TLS (psa_crypto.c) with Silicon Labs Secure Engine drivers; no Mbed TLS version or message string is present
- Note: Presence rests on PSA API constants only (no software AES/SHA tables: AES/CCM run on the Secure Engine).
