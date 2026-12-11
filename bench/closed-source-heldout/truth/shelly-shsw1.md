# Ground truth: shelly-shsw1

- Product: Shelly 1 (SHSW-1) Gen1 relay firmware 1.14.0 (ESP8266, Mongoose OS)
- Layout: Vendor zip 'switch1-1.0': manifest.json (build_id 20230913-112003/v1.14.0-gcb84623), rboot.bin (0x0), switch1.bin (fw, 613504 B at 0x8000), fs.bin (SPIFFS 256 KiB), esp_init_data_default_v08.bin. The scan target is the extracted directory.

Summary: 7 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### shelly-switch1-firmware @ 1.14.0  (vendor, image, confidence high)
- Files: `switch1.bin`, `fs.bin`, `manifest.json`
- Version basis: manifest.json build_id '20230913-112003/v1.14.0-gcb84623'; api.shelly.cloud lists SHSW-1 as v1.14.0-gcb84623; source paths '.../She/shelly/devices/switch1/src/...'

### mongoose-os @ 2.20.0-54-g139759ae  (third-party, static-embedded, confidence medium)
- Files: `switch1.bin`
- Version basis: string '20230913-112003/2.20.0-54-g139759ae' next to the app build id; 'Mongoose OS %s (%s)', paths '/mongoose-os/src/mgos_*.c'

### mongoose @ 6.18  (third-party, static-embedded, confidence high)
- Files: `switch1.bin`
- Version basis: 'Mongoose/6.18' in the HTTP client User-Agent / server string; '.../mos-libs/mongoose/src/mongoose.c'

### mbedtls @ 2.16.6  (third-party, static-embedded, confidence high)
- Files: `switch1.bin`
- Version basis: string '2.16.6-cesanta1' beside 'mbedtls_module' / 'mbedtls_level' config keys

### rboot @ 1.2.1  (third-party, image, confidence high)
- Files: `rboot.bin`
- Version basis: 'rBoot v1.2.1-cesanta1 - richardaburton' in rboot.bin

### esp8266-nonos-sdk @ 3.0.6-dev  (third-party, static-embedded, confidence medium)
- Files: `switch1.bin`
- Version basis: SDK version string '3.0.6-dev(865fa65)' at switch1.bin+0x10 and 'SDK ver: %s compiled @ Jan 24 2022 08:56:07', 'phy_version: %d.%d, ..., NONOS'

### lwip @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `switch1.bin`
- Version basis: 'Mongoose %s, LwIP %u.%u.%u' format and 'eagle_lwip_if.c', 'lwip_mdns.c'; release only formed at run time

### spiffs @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `switch1.bin`, `fs.bin`
- Version basis: 'esp_spiffs_erase', 'SPIFFS mount failed', 'vfs-fs-spiffs'; no release stated
