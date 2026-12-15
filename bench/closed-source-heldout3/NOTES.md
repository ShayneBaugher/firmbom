# Held-out set 3: notes

Truth changes after scanning: none.

## Truth gaps found after scanning (recorded, not applied, while the set is held-out)

- linksys-mx4200: Apple HomeKit ADK in `usr/bin/WiFiRouter` (HAP platform source names
  `/PAL/HAPPlatformRandomNumber.c`, `/PAL/HAPPlatformMFiHWAuth.c`, `/PAL/HAPPlatformServiceDiscovery.c`).
- teltonika-rut241: Vue 3.5.22 (with @vue/reactivity, runtime-core, runtime-dom, shared), vue-router 4.5.1 and
  pinia 2.3.1 in `www/assets/vendor-*.js`, and tailwindcss 4.1.14 in `www/assets/style-*.css`. Each carries its own
  license banner (for example "vue v3.5.22 ... @license MIT").
- teltonika-rut241: luasocket 3.0-RC1 inside luasec's `usr/lib/lua/ssl.so`, which compiles in LuaSocket's buffer
  and I/O code. An embedded copy, beside the luasocket package row.

- zyxel-nas326: the truth lists "targetcli" for both `site-packages/targetcli` and `site-packages/rtslib`.
  firmbom reports targetcli-fb, rtslib-fb and configshell-fb (the three PyPI projects of the free-branch
  targetcli), so two of them count as false identities.
- zyxel-nas326: "entropizer 0.1.0" in the truth is the jquery-entropizer plugin (its banner says
  "jquery-entropizer - 0.1.0"); Entropizer itself is a separate library.

## Teltonika false identities, sorted (first run, 196)

- 186 are Teltonika's own opkg packages (vuci-app-*, data-sender-*, gsmd, mobutils, rut_fota, libtlt_*, and
  others). Each is in `usr/lib/opkg/status`, and the truth counts their files as vendor files. The scorer counts
  any component not in the truth's third-party list, so these are the scorer's view, not firmbom errors.
- 9 are truth gaps (listed above).
- 1 was a firmbom error: wireguard-linux 1.0.0, read from the 5.15.200 kernel image, where WireGuard is mainline.
  This is fixed after the first run, so the kernel tree's own driver is no longer reported as wireguard-linux.
- linksys-mx4200: Qualcomm's QSDK Wi-Fi driver (qca-wifi). It is proprietary third-party code, which the truth
  leaves out by policy; firmbom reports it.
