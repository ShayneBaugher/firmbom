# Ground truth: tradfri-bulb-cws

- Product: IKEA TRADFRI bulb E27 C/WS opal 600 (LED1624G9E27EU), Silicon Labs EFR32 Zigbee SoC
- Layout: IKEA signed OTA wrapper ('NGIS' header, payload @0x1e8 size 0x378ac, signature data before and 0x200 bytes after) around a Zigbee OTA file (magic 0x0BEEF11E, manufacturer 0x117c, image type 0x2803, file version 0x23093631, header string 'EBL tradfri_wrgb'). Sub-elements: tag 0x0000 (upgrade image, 0x34c80 B, body @0x226) = a plaintext Silicon Labs EBL (header tag 0x0000 with the EmberZNet AAT, 106 ERASEPROG 0xfd03 blocks, end tag 0xfc04) rebuilding to a 215188-byte flash image at 0x4080..0x38914 (Cortex-M EmberZNet SoC application, entropy ~6.8, not encrypted); tag 0xffbf (64 B, ECDSA signature) and tag 0xffbe (0x2ba2 B, body @0x34ef2) = IKEA's RAM-executed ECDSA check code built with Silicon Labs emlib. Offsets 'flash+0x..' are in the rebuilt flash image (address = 0x4080 + offset).
- Location convention: `<file>#zigbee-ota-ebl(@0x226)` is the EBL upgrade-image sub-element starting at that download offset (rebuild with scripts/tradfri-bulb-cws/ebl2bin.py); `<file>#zigbee-ota-subelement-0xffbe(@0x34ef2)` is the 0xffbe sub-element.
- The EBL AAT carries softwareVersion 0x6311, softwareBuild 245 and timestamp 0x6321a5c0 (2022-09-14); these could encode a stack release but the image states no EmberZNet release as text, so none is recorded.

Summary: 3 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### ikea-tradfri-bulb-cws-firmware @ 2.3.093  (vendor, image, confidence high)
- Files: `10035515-TRADFRI-bulb-cws-2.3.093.ota.ota.signed#zigbee-ota-ebl(@0x226)`, `10035515-TRADFRI-bulb-cws-2.3.093.ota.ota.signed#zigbee-ota-subelement-0xffbe(@0x34ef2)`
- Version basis: Basic cluster strings 'IKEA of Sweden', 'TRADFRI bulb E27 C/WS opal 600', '20220816', 'LED1624G9E27EU', '2.3.093' (flash+0x32b75..0x32bd9, download 0x3315b..0x331bf); Zigbee OTA file version 0x23093631 and header string 'EBL tradfri_wrgb' (download 0x1fc); file name

### emberznet @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `10035515-TRADFRI-bulb-cws-2.3.093.ota.ota.signed#zigbee-ota-ebl(@0x226)`
- Version basis: EmberZNet SoC stack and application-framework source names 'zigbee-stack.c' (flash+0xf23f), 'sim-eeprom2-internal.c', 'lower-mac-efr32.c', 'upper-mac.c', 'af-main-soc.c', 'ember-base-configuration.c', 'ota-storage-eeprom.c', 'gp-data.c', EMBER_* status names, 'ZigBeeAlliance09'; EBL container with EmberZNet AAT (type 0x0AA7); no release stated as text

### rail @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `10035515-TRADFRI-bulb-cws-2.3.093.ota.ota.signed#zigbee-ota-ebl(@0x226)`
- Version basis: library name 'librail.a' (flash+0x53d4) next to the EFR32 radio code ('lower-mac-efr32.c', 'EFR32 GHz/MHz'); no release stated

### emlib @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `10035515-TRADFRI-bulb-cws-2.3.093.ota.ota.signed#zigbee-ota-subelement-0xffbe(@0x34ef2)`
- Version basis: assert paths 'C:\cygwin64\home\mape1103\ecdsa\hertz-ecdsa\IAR-ramcode\iar\emlib\src\em_crypto.c' (sub-element 0xffbe +0xcb8), 'em_cmu.c', 'em_emu.c', 'em_rtcc.c'; no release stated
