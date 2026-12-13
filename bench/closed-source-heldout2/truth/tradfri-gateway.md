# Ground truth: tradfri-gateway

- Product: IKEA TRADFRI gateway E1526 (Cypress/Broadcom BCM43907 WICED host + Silicon Labs Zigbee NCP over EZSP)
- Layout: IKEA signed OTA wrapper: 'NGIS' header (u32 LE words: 0xc, 0x3f2, 0x6fc, payload offset 0x708, payload size 0xdb2f0, end 0xdb9f8, 0xb, 0x4000, 0x37) with RSA signature/certificate data before the payload and a 0x200-byte signature after it. Payload @0x708 is a plain (unencrypted, entropy ~7.1 for code) 32-bit ARM ET_EXEC ELF for the BCM43907 application CPU (.text 0x4a0008 size 0xb9d98, .rodata 0x15178, .data 0x27f4): one statically linked image of ThreadX/NetX Duo, the Cypress WICED SDK, Apple HomeKit ADK (mbedTLS PAL), jansson, the EZSP host side of EmberZNet and IKEA's gateway application (CoAP, MQTT/AWS IoT shadow, Sonos, Alexa/Google pairing). No Zigbee NCP image (no EBL/GBL/Zigbee-OTA magic) and no Linux inside. Offsets 'elf+0x..' are relative to the ELF start (download offset = elf + 0x708).
- Location convention: `<file>#elf(@0x708)` is the ELF carved from the download at that offset (scripts/tradfri-gateway/carve.py).

Summary: 7 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### ikea-tradfri-gateway-firmware @ 1.21.57  (vendor, image, confidence high)
- Files: `10032198-2.2-TRADFRI-gateway-1.21.57.p.elf.sig.ota.signed#elf(@0x708)`
- Version basis: strings 'IKEA of Sweden', 'TRADFRI gateway', 'E1526', '20260422', '1.21.57' together at elf+0xc19ad..0xc1a11 (Zigbee Basic cluster data); file name '...TRADFRI-gateway-1.21.57...'; app source names 'apps/gateway/gw_homekit.c'; OTA feed 'http://fw.ota.homesmart.ikea.net/feed/version_info.json'

### netx-duo @ 5.12.5.2  (third-party, static-embedded, confidence high)
- Files: `10032198-2.2-TRADFRI-gateway-1.21.57.p.elf.sig.ota.signed#elf(@0x708)`
- Version basis: 'Copyright (c) 1996-2020 Express Logic Inc. * NetX Duo Cortex-M3/GNU Version G5.12.5.2 SN: 4712-108-0515 *' (elf+0xd932c); 'NetX IP', 'NetX DHCP Client', 'NetX AutoIP'

### threadx @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `10032198-2.2-TRADFRI-gateway-1.21.57.p.elf.sig.ota.signed#elf(@0x708)`
- Version basis: ThreadX timer thread name 'System Timer Thread' (elf+0xbb118); NetX Duo (above) runs only on ThreadX; no ThreadX version banner in the image

### wiced-sdk @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `10032198-2.2-TRADFRI-gateway-1.21.57.p.elf.sig.ota.signed#elf(@0x708)`
- Version basis: 'Wiced Config' (elf+0xcdf51), 'WICEDsock', 'wiced_ssdp/1.0', 'WICED-Acc-WAC', 'Cypress BCM47XX 10/100/1000 Mbps Ethernet Controller' (elf+0xce1e5), 'Gateway HW BRCM43907: chip:%04x ...', WLAN iovar names 'bsscfg:wsec', 'ampdu_ba_wsize'; no SDK release stated

### apple-homekit-adk @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `10032198-2.2-TRADFRI-gateway-1.21.57.p.elf.sig.ota.signed#elf(@0x708)`
- Version basis: source paths 'libraries/mfi/apple_homekit_adk/HAP/../../apple_homekit_adk/HAP/HAPAccessoryServer.c' (elf+0xc2553) and ~50 more HAP*/HAPPlatform* files; 'adk-version' characteristic name, HAP protocol versions '1.1.0'/'2.2.0' (not the ADK release); no ADK release stated

### mbedtls @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `10032198-2.2-TRADFRI-gateway-1.21.57.p.elf.sig.ota.signed#elf(@0x708)`
- Version basis: HomeKit ADK crypto PAL 'libraries/mfi/apple_homekit_adk/PAL/Crypto/MbedTLS/HAPMbedTLS.c' (elf+0xcaf98) and 'ssl_client2' / 'DTLS server' names; mbedTLS's own error/version strings are not compiled in; no release stated

### jansson @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `10032198-2.2-TRADFRI-gateway-1.21.57.p.elf.sig.ota.signed#elf(@0x708)`
- Version basis: jansson parser messages '\u0000 is not allowed without JSON_ALLOW_NUL' (elf+0xc0a42), "'[' or '{' expected", 'maximum parsing depth reached', 'NUL byte in object key not supported'; no release stated

### emberznet @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `10032198-2.2-TRADFRI-gateway-1.21.57.p.elf.sig.ota.signed#elf(@0x708)`
- Version basis: EZSP host library: 'ezspSetManufacturerCode(): sendCommand() failed with status 0x%x' (elf+0xc1b77), 'ezspZllSetDataToken', 'ezspErrorHandler', 'EZSP thread'; the NCP's release is read at run time ('Zigbee NCP: ver 0x%02x ... [%d.%d.%d'), none stated
