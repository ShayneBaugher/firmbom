# esp-at-c3 — ESP32-C3-MINI-1 ESP-AT v3.3.0.0, factory_MINI-1.bin

Scanned image: `factory/factory_MINI-1.bin` (4 MiB). Evidence also from the same build folder: `esp-at.elf`, `esp-at.map`, `sdkconfig`, `flasher_args.json`, `partition-table.bin`. Scripts: `D:\firmbom-work\closed-corpus\work\assess-D\esp*.sh`, `strmap.py`, `esp11.py`.

## Layout (verified byte-for-byte against the build artefacts)

| flash offset | content | code? |
|---|---|---|
| 0x0 | bootloader.bin (ESP-IDF 2nd-stage bootloader) | yes |
| 0x8000 | partition table (otadata, phy_init, nvs, at_customize, ota_0 @0x60000, ota_1 @0x230000) | no |
| 0xd000 | ota_data_initial | no |
| 0x1e000 | at_customize.bin (AT partition table) | no |
| 0x1f000 | mfg_nvs.bin (factory params, certs) | no |
| 0x60000 | esp-at.bin app (ota_0) | yes |

ESP32-C3 mask ROM code (BT controller core, wifi/pp/net80211 ROM parts, libc subset) is referenced by the app but is NOT in the flash image, so it is not listed.

## What is linked (esp-at.map, input sections with non-zero size in .flash.text/.flash.rodata/.iram0.text/.dram0.data)

ESP-IDF components: app_update, at, bootloader_support, bt, cxx, driver, efuse, esp-tls, esp_app_format, esp_common, esp_eth, esp_event, esp_http_client, esp_https_ota, esp_hw_support, esp_netif, esp_partition, esp_phy, esp_pm, esp_ringbuf, esp_rom, esp_system, esp_timer, esp_wifi, freertos, hal, heap, http_parser, json, log, lwip, main, mbedtls (mbedcrypto/mbedtls/mbedx509), mqtt, newlib, nvs_flash, pthread, riscv, soc, spi_flash, tcp_transport, vfs, wpa_supplicant; managed component espressif__mdns; vendor libesp32c3_at_core.a; binary blobs libbtdm_app, libbtbb, libphy, libcoexist, libcore, libmesh, libnet80211, libpp, libsmartconfig; toolchain libc_nano, libm_nano, libstdc++, libgcc.
LOADed but contributing nothing (gc'd): unity, cmock, console, esp_adc, esp_gdbstub, esp_hid, esp_http_server, esp_lcd, protobuf-c, protocomm, esp_local_ctrl, espcoredump, wear_levelling, sdmmc, fatfs, spiffs, wifi_provisioning, espressif__esp_websocket_client, espressif__xz, espressif__bootloader_support_plus, mbedtls everest/p256-m, libespnow, libwapi. These are NOT listed.

## Components

- **esp-at 3.3.0.0** (vendor, image): `at_exe_cmd_gmr` (libesp32c3_at_core.a at_baseCmd.c) calls `sniprintf("AT version:%d.%d.%d.%d%s(%s%s - %s - %s %s)", 3,3,0,0, ...)` — immediates `li a3,3; li a4,3; li a5,0; li a6,0` — with core commit "3b13d04" and "ESP32C3". libat contains "release-v3.3.0.0" (user-docs URL). esp_app_desc: project "esp-at", version "v2.4.0.0-649-gbe332568-dirty" (git describe of the esp-at repo), May 8 2024 08:51:24.
- **esp-idf 5.0.6**: esp_app_desc.idf_ver "v5.0.6-dirty" (factory 0x60090); bootloader "v5.0.6-dirty" and "ESP-IDF %s 2nd stage bootloader" (factory 0x1580/0x15a3). Covers the bootloader and all Espressif-authored IDF component code in the app, including the in-tree BlueDroid BLE host (`components/bt/host/bluedroid/...`) and esp-mqtt (`mqtt`), which are maintained as part of IDF and are not listed separately.
- **freertos** (no version): `components/freertos/FreeRTOS-Kernel/{tasks,queue,timers,event_groups}.c` paths in app; libfreertos.a. No "FreeRTOS Kernel V…" string is linked. External: IDF v5.0.x bundles FreeRTOS-Kernel V10.4.3 (IDF fork).
- **lwip** (no version): `components/lwip/lwip/src/core/*.c`, `api/*.c` paths; liblwip.a (~145 KB). No version string. External: esp-lwip 2.1.3 fork.
- **mbedtls** (no version): libmbedcrypto/libmbedtls/libmbedx509 from `esp-idf/mbedtls/mbedtls/library`; `mbedtls_ssl_*` error strings. `mbedtls_version_get_string` not linked. The object `psa_crypto_driver_wrappers_no_static.c.obj` exists only in mbedTLS >= 3.5.0 (recorded as external hint only).
- **wpa_supplicant** (no version): libwpa_supplicant.a (~88 KB: sae_*, wpa3_*, wps_*, `src/rsn_supp/wpa_ie.c`); hostap code ported by IDF.
- **cjson** (no version): libjson.a(cJSON.c.obj) contributes 3 KB of code; `cJSON_Version` was garbage-collected so no version in image.
- **http_parser** (no version): libhttp_parser.a(http_parser.c.obj), path `components/http_parser/http_parser.c`; `http_parser_version` gc'd.
- **tlsf** (no version): `components/heap/tlsf/tlsf.c`, `tlsf_block_functions.h` assert paths; libheap.a(tlsf.c.obj).
- **espressif-mdns** (no version): `/./managed_components/espressif__mdns/mdns.c` assert strings; libespressif__mdns.a (~40 KB). Component-registry package separate from IDF; its version is not in the image.
- **newlib** (no version): libc_nano.a/libm_nano.a from `riscv32-esp-elf/esp-2022r1-11.2.0` toolchain (map); source paths `/builds/idf/crosstool-NG/.build/riscv32-esp-elf/src/newlib/newlib/libc/stdlib/dtoa.c` etc. in the app.
- **gcc 11.2.0** (runtime only: libgcc.a ~1 KB, libstdc++.a ~5 KB): map path `.../lib/gcc/riscv32-esp-elf/11.2.0/...`; ELF .comment "GCC: (crosstool-NG esp-2022r1) 11.2.0".
- **esp32-wifi-lib** (no release version): libnet80211, libpp, libcore, libcoexist, libmesh (64-byte stub), libsmartconfig. Embedded commit-id strings in libnet80211 ieee80211_api.o: "3e50827", "d6292e0", "639c8f9", "9b99702" (factory 0x8add0–0x8ade8) and "dbb7b72" (wifi_lmac_init, 0x8b054); could not unambiguously attribute which id is which library, so recorded as properties, not version. Smartconfig `SC_VERSION` = "V3.0.1".
- **esp-phy-lib 1150**: `get_phy_version_str()` = sprintf("%d,%s,%s,%s", phy_get_rf_cal_version() /* li a0,1150 */, "7c3c08f", "Jan 24 2024", "17:32:21") — the IDF "phy_version 1150,7c3c08f,..." banner. libbtbb: "libbtbb version: %s, %s, %s" = "5cf6ebc", "Jan 24 2024", "17:32:36".
- **esp32c3-bt-lib** (no version): libbtdm_app.a (~78 KB); `btdm_controller_get_compile_version_impl` resolves into chip ROM (0x400008e8), so no controller version string in flash.

## Medium-confidence items
None. (Presence of all items is from the map + matching strings in the flash image; versions given only where stated.)
