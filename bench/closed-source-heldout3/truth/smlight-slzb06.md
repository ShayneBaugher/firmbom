# Ground truth: smlight-slzb06

- Product: SMLIGHT SLZB-06 series Zigbee/Thread coordinator, ESP32 core firmware SLZB-OS v3.4.7
- Layout: slzb-os-v3.4.7-ota.bin = ESP32 application image (magic 0xe9, 6 segments) with esp_app_desc at 0x20: version 'b01dda1', project 'arduino-lib-builder', 'Nov 25 2026 14:44:49', idf_ver 'v5.5.4-260413-dirty'. One statically linked image of ESP-IDF, Arduino-ESP32, the Berry scripting VM, esp_littlefs, esp_wireguard and SMLIGHT's SLZB-OS application; 53 gzip web assets (web UI, Bootstrap, jQuery, marked, Prism) embedded in rodata. No Zigbee radio (CC2652/EFR32) image inside. Offsets are file offsets; 'gz@0x..' is the gzip stream at that offset.

Summary: 17 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### smlight-slzb-os @ 3.4.7  (vendor, image, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: 'v3.4.7' at 0xcbc4 next to 'primary_fw_version'; 'SLZB-OS' (0x7828), model names 'SLZB-06', 'SLZB-06M', 'SLZB-06Mg24', 'SLZB-06P7' (0x7b60..); BERRY_DOCS web asset 'SLZB-OS v3.3.3.dev7' (gz@0x8a8fa, docs history); file name slzb-os-v3.4.7-ota.bin
- Also stated as: v3.4.7

### esp-idf @ 5.5.4  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: esp_app_desc idf_ver 'v5.5.4-260413-dirty' at 0x90 (repeated at 0x2027b); '//IDF/components/hal/esp32/include/hal/gpio_ll.h', '//IDF/components/freertos/app_startup.c'; '  ESP-IDF Version   : %s'
- Also stated as: v5.5.4-260413-dirty, v5.5.4

### arduino-esp32 @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: esp_app_desc project name 'arduino-lib-builder' (0x50); source paths '.../.platformio/packages/framework-arduinoespressif32/libraries/LittleFS/src/LittleFS.cpp', '.../Network/src/NetworkClient.cpp', '.../WebServer/src/WebServer.cpp', '.../AsyncUDP/src/AsyncUDP.cpp', '.../ESPmDNS/src/ESPmDNS.cpp' (0x300f..); '  Arduino Version   : %s' is filled at run time; no release stated

### freertos @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: '//IDF/components/freertos/FreeRTOS-Kernel/queue.c' (0x23890), '.../tasks.c', 'CONFIG_FREERTOS_NUMBER_OF_CORES'; ESP-IDF's FreeRTOS kernel, no kernel release string

### lwip @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: '/IDF/components/lwip/lwip/src/api/sockets.c' (0x26bcf), '.../core/dns.c', '.../apps/sntp/sntp.c', 'lwip_recvfrom_udp_raw: invalid arguments'; no release stated

### mbedtls @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: 'tls error: 0x%x (%s), mbedtls: -0x%04x' (0x5c9e), 'mbedtls_ssl_conf_psk returned %d', 'mbedtls_ctr_drbg_seed: %i', 'ESP_ERR_MBEDTLS_CERT_PARTLY_OK'; mbedTLS's own version string not compiled in

### newlib @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: '/builds/idf/crosstool-NG/.build/xtensa-esp-elf/src/newlib/newlib/libc/stdlib/random.c' (0x416cb), '.../string/strtok.c', '.../stdlib/gdtoa-gethex.c'; no release stated

### http_parser @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: '//IDF/components/http_parser/http_parser.c' (0x2eace), 'HTTP_PARSER_ERRNO(parser) == HPE_OK', symbol 'http_parser_execute'

### tlsf @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: '//IDF/components/heap/tlsf/tlsf_block_functions.h' (0x227ea), 'tlsf_add_pool: Memory must be aligned by %u bytes.'

### esp32-wifi-lib @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: Wi-Fi blob source name 'ieee80211_output.c' (0x40ca6), 'esp_wifi_init 0x%x: %s'; no library version string

### esp-phy-lib @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: 'phy_version: %d, %s, %s, %s' (0x2a1580, PHY library) and 'I (%lu) %s: phy_version %s'; version is printed at run time, not stated

### esp_littlefs @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: '/./managed_components/joltwallet__littlefs/src/esp_littlefs.c' (0x37f8b), '/./managed_components/joltwallet__littlefs/src/littlefs/lfs.c' (0x385b3), 'esp_littlefs could not be malloced'; no release stated

### esp_wireguard @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: 'lib/esp_wireguard/src/wireguardif.c' (0xb97a), tag 'esp_wireguard' (0xb31e), 'wireguardif_disconnect: peer_index: %hhu err: %i', 'Bad X25519'; no release stated

### berry @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: Berry VM messages 'truncated bytecode file.', 'invalid %s count in bytecode (got %u).' (0x468..), 'strict: redefinition of builtin '%s'', 'native constructor cannot return NULL'; 'zcn_be: %u, using berry on_cmd() for: ...', '/lib/berry_modules/src/be_zcn_module.cpp' (0x8c57); no release stated

### bootstrap @ 5.3.2  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: '/*! * Bootstrap v5.3.2 (https://getbootstrap.com/) * Copyright 2011-2023 The Bootstrap Authors' in gz@0x86ab2 (JS) and 'Bootstrap  v5.3.2' in gz@0x66820 (CSS)

### jquery @ 3.2.1  (third-party, static-embedded, confidence medium)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: minified jQuery without banner in gz@0x6dfd1: 'v="3.2.1"' used as 'jquery:v', '"jQuery"+(v+Math.random())', 'jQuery.Deferred exception: '; served as '/js/jquery-min.js' (0x18bab)

### marked @ 15.0.7  (third-party, static-embedded, confidence high)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: '/** * marked v15.0.7 - a markdown parser * Copyright (c) 2011-2025, Christopher Jeffrey. (MIT Licensed)' in gz@0x6b336

### prismjs @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `slzb-os-v3.4.7-ota.bin`
- Version basis: minified Prism in gz@0x9248d: 'manual:e.Prism&&e.Prism.manual', 'disableWorkerMessageHandler', 'global.Prism=e'; no version string

Arduino-ESP32 source paths name a PlatformIO package directory under a build user's home folder; only the package-relative part is quoted here.
