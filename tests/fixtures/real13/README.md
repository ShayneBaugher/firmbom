# Fixtures for `tests/test_real13_named.py`

| File | How it was obtained |
|---|---|
| `rp2350-head.bin` | the first 10,496 bytes of the flat flash image rebuilt from the UF2 `firmware-pico2-2.7.26.54e0d8d.uf2` in the Meshtastic 2.7.26 `firmware-rp2350.zip` (`https://github.com/meshtastic/firmware/releases`; family `0xe48bff59`, base `0x10000000`). Two picobin blocks (an IMAGE_DEF and an ignored block) closing a loop. |
| `otadata.bin` | the 8,192-byte `otadata` partition (flash offset `0xe000`) of Meshtastic 2.7.26 `firmware-heltec-hru-3601-2.7.26.54e0d8d.factory.bin` (ESP32-C3), cut out with the factory image's own partition table. |
| `nvs-test.bin` | built with Espressif's `esp-idf-nvs-partition-gen` (PyPI, run in WSL: `python -m esp_idf_nvs_partition_gen generate nvs.csv nvs-test.bin 0x4000`) from a CSV with one namespace, a string, a u32, a u8 and a 16-byte blob (NVS format version 2). |
| `dfu-test.zip` | built with `adafruit-nrfutil` 0.5.3.post16 (PyPI, WSL): `adafruit-nrfutil dfu genpkg --dev-type 0x0052 --dev-revision 0xFFFF --application-version 0x00010203 --sd-req 0xB6,0xAB --application app-small.bin dfu-test.zip`, where `app-small.bin` is the first 6,000 bytes of the application of a Meshtastic nRF52840 OTA package. || `ath11k-board-2.bin` | `lib/firmware/ath11k/IPQ8074/hw2.0/board-2.bin` (131,176 bytes) of the OpenWrt 25.12.6 qualcommax/ipq807x aliyun_ap8220 squashfs factory image (`https://downloads.openwrt.org/releases/25.12.6/targets/qualcommax/ipq807x/`), unchanged. |
| `esp-partition-table.bin` | the 3,072-byte partition table at flash `0x8000` of the Meshtastic 2.7.26 `firmware-heltec-hru-3601-2.7.26.54e0d8d.factory.bin` (see `otadata.bin`). |
| `tzif-europe-london` | `usr/share/zoneinfo/Europe/London` of Alpine 3.x `tzdata-2026f-r0.apk` (`https://dl-cdn.alpinelinux.org/alpine/latest-stable/main/x86_64/`), unchanged. |
| `tzif-right-europe-london` | `usr/share/zoneinfo/right/Europe/London` of `tzdata-right-2026f-r0.apk` (leap seconds listed), unchanged. |
| `us.bmap` | `usr/share/bkeymaps/us/us.bmap.gz` of `kbd-bkeymaps-2.10.0-r0.apk`, gunzipped. |
| `amdgpu-bonaire_rlc.bin`, `amdgpu-raven_gpu_info.bin` | `amdgpu/bonaire_rlc.bin` and `amdgpu/raven_gpu_info.bin` of linux-firmware (`https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/amdgpu/`), unchanged. |
