# terramaster-f2-210: held-out 4 error sort

Inputs: score.json (146 false identities, 12 wrong versions, 8 unsupported), firmbom sbom.cdx.json (h4-main), truth terramaster-f2-210.cdx.json/.md, image bytes under x\tosroot (plus tmp/firmware_2g.img initramfs decompressed in memory, mnt/bootdev/php7-all.tar read as xz tar). Offsets are file offsets in the named file. Families (frpc Go deps, gst1-*-rtk, kmod-*) keep one row per scorer item.

| # | list | item | category | truth entry | evidence |
|---|---|---|---|---|---|
| 1 | false | `Firefox ActiveX Plugin@-` | truth-gap | - | usr/www/tos/lib/plugins/officeView/bin/TNASofficeActiveX.zip member Firefox_Chrome_ActiveX.exe (Inno Setup 5.4.2 installer of an ActiveX host plugin for Firefox/Chrome; Windows client add-on shipped in the image, third-party, not in truth) |
| 2 | false | `Firefox ActiveX Plugin@-` | firmbom-error | - | same Firefox_Chrome_ActiveX.exe emitted twice (once from Inno metadata, once from PE version info) - unmerged self-duplicate |
| 3 | false | `WebOffice ActiveX Control Module@7, 0, 1, 0` | truth-gap | - | WebOffice.ocx in TNASofficeActiveX.zip and WebOffice.cab: PE VERSIONINFO "WebOffice ActiveX Control Module" 7,0,1,0 (commercial third-party ActiveX); version string should be normalised to 7.0.1.0 |
| 4 | false | `underscore@1.3.3` | truth-gap | - | usr/www/tos/static/js/lib/ace/emmet.min.js: "Underscore" @0x2c, "1.3.3" @0x34e; truth notes emmet "bundles underscore" but does not list it |
| 5 | false | `excanvas@-` | truth-gap | - | usr/www/js/excanvas.js (ExplorerCanvas, "Copyright 2006 Google Inc." @0x3) |
| 6 | false | `glibc@-` | duplicate | glibc@2.19 | second glibc from lib/libpthread-2.19.so, lib/librt-2.19.so, usr/bin/ldd (version floor only) beside the matched glibc 2.19; file names state 2.19 |
| 7 | false | `kmod-cfg80211@-` | duplicate | linux-backports@2017-11-01 | versionless .ko-derived component for cfg80211.ko beside opkg kmod-cfg80211@4.4.18+2017-11-01-4 |
| 8 | false | `kmod-compat@-` | naming | linux-backports@2017-11-01 | compat.ko is in the truth linux-backports file list; "compat" is not a truth alias (backports/compat-wireless are) |
| 9 | false | `kmod-lib80211@-` | duplicate | linux-backports@2017-11-01 | versionless .ko-derived component for lib80211.ko beside opkg kmod-lib80211@4.4.18+2017-11-01-4 |
| 10 | false | `kmod-lib80211_crypt_ccmp@-` | naming | linux-backports@2017-11-01 | lib80211_crypt_ccmp.ko, backports module (vermagic 4.4.18-g8bcbd8a-dirty), opkg-packaged in kmod-lib80211 (Source package/kernel/mac80211) |
| 11 | false | `kmod-lib80211_crypt_tkip@-` | naming | linux-backports@2017-11-01 | lib80211_crypt_tkip.ko, as above |
| 12 | false | `kmod-lib80211_crypt_wep@-` | naming | linux-backports@2017-11-01 | lib80211_crypt_wep.ko, as above |
| 13 | false | `kmod-mac80211@-` | duplicate | linux-backports@2017-11-01 | versionless .ko-derived component for mac80211.ko beside opkg kmod-mac80211@4.4.18+2017-11-01-4 |
| 14 | false | `libnutclient@2.7.4` | naming | nut@- | NUT client library (usr/lib/libnutclient.so.0.0.0, in the truth nut file list); truth also lacks the version: usr/lib/pkgconfig/libupsclient.pc "Version: 2.7.4" @0xd3 |
| 15 | false | `libnutscan@2.7.4` | naming | nut@- | NUT scan library (usr/lib/pkgconfig/libnutscan.pc 2.7.4); same truth version gap |
| 16 | false | `libupsclient@2.7.4` | naming | nut@- | usr/lib/libupsclient.so.4.0.0 is in the truth nut file list; libupsclient.pc "Version: 2.7.4" -> truth nut version should be 2.7.4 |
| 17 | false | `linenoise@-` | truth-gap | - | usr/bin/redis-cli: linenoise* functions (linenoiseHistoryLoad @0x684c ...), redis deps/linenoise |
| 18 | false | `lua-cjson@2.1.0` | truth-gap | - | usr/bin/redis-server @0x2e9cb8: "cjson" _NAME / "2.1.0" _VERSION (redis deps/lua cjson module) |
| 19 | false | `lua@5.1` | duplicate | lua@5.1.5 | Lua inside redis-server/redis-check-aof; image states "Lua 5.1.5" @0x2e6d46 (firmbom left it ambiguous at 5.1); same release as matched truth lua 5.1.5 |
| 20 | false | `msgpack-c@0.4.0` | firmbom-error | lua-cmsgpack@0.4.0 (missed) | wrong project: redis-server @0x2ea6a8 says "lua-cmsgpack 0.4.0" (_NAME/_VERSION of the Lua module); msgpack-c is a different project. Renaming fixes a false ID and a miss |
| 21 | false | `hiredis@-` | duplicate | hiredis@0.14.0 | redis-bundled hiredis in redis-benchmark/redis-cli ("hiredis.c" @0x21a5f0); truth hiredis already matched by libhiredis 0.14.0-2; bundled copy has no stated release |
| 22 | false | `cjson@-` | truth-gap | - | usr/sbin/ter_cp (vendor program) statically contains cJSON: "cJSON.c" @0x11398, cJSON_malloc etc.; no release stated |
| 23 | false | `normalize.css@2.1.3` | truth-gap | - | usr/www/tos/static/style/bootstrap.css "normalize.css v2.1.3" @0x958; truth notes it in the bootstrap entry but does not list it |
| 24 | false | `swfobject@2.2` | truth-gap | - | usr/www/tos/static/js/lib/jquery-lib.js "SWFObject v2.2" @0xb5cf (truth lists other plugins from this file separately) |
| 25 | false | `is-buffer@-` | truth-gap | - | axios.min.js and wap vendor bundles: is-buffer helper ("feross" @0xb96 in axios.min.js); no release stated |
| 26 | false | `sizzle@2.3.3` | truth-gap | - | usr/www/wap/static/js/vendor.2f29610bc64d683811f8.js "Sizzle CSS Selector Engine v2.3.3" @0x1d77c (inside jQuery 3.3.1 there) |
| 27 | false | `vue-i18n@8.6.0` | truth-gap | - | usr/www/wap/static/js/vendor.2f29610bc64d683811f8.js "vue-i18n v8.6.0" @0x33267 |
| 28 | false | `zlib@1.2.3` | truth-gap | - | usr/lib/python2.7/distutils/command/wininst-6.0.exe "inflate 1.2.3 Copyright" @0x7e21 (also wininst-7.1/8.0/9.0 etc.); Windows installer stubs shipped with python-distutils |
| 29 | false | `github.com/fatedier/frp@0.30.0` | truth-gap | - | usr/sbin/dgconsole is a renamed frpc: Go buildinfo @0x4fd3c4 "path github.com/fatedier/frp/cmd/frpc", "mod github.com/fatedier/frp (devel)", dep list with this exact module@version; frp version "frp0.30.0" @0x4e1a25. Truth counts dgconsole only as vendor + go stdlib |
| 30 | false | `github.com/armon/go-socks5@v0.0.0-20160902184237-e75332964ef5` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 31 | false | `github.com/fatedier/beego@v0.0.0-20171024143340-6c6a4f5bd5eb` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 32 | false | `github.com/fatedier/golib@v0.0.0-20181107124048-ff8cd814b049` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 33 | false | `github.com/fatedier/kcp-go@v2.0.4-0.20190803094908-fe8645b0a904+incompatible` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 34 | false | `github.com/golang/snappy@v0.0.0-20170215233205-553a64147049` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 35 | false | `github.com/gorilla/mux@v1.7.3` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 36 | false | `github.com/hashicorp/yamux@v0.0.0-20181012175058-2f1d1f20f75d` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 37 | false | `github.com/klauspost/cpuid@v1.2.0` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 38 | false | `github.com/klauspost/reedsolomon@v1.9.1` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 39 | false | `github.com/pires/go-proxyproto@v0.0.0-20190111085350-4d51b51e3bfc` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 40 | false | `github.com/pkg/errors@v0.8.1` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 41 | false | `github.com/rakyll/statik@v0.1.1` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 42 | false | `github.com/rodaine/table@v1.0.0` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 43 | false | `github.com/spf13/cobra@v0.0.3` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 44 | false | `github.com/spf13/pflag@v1.0.1` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 45 | false | `github.com/templexxx/xor@v0.0.0-20170926022130-0af8e873c554` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 46 | false | `github.com/tjfoc/gmsm@v0.0.0-20171124023159-98aa888b79d8` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 47 | false | `golang.org/x/crypto@v0.0.0-20190820162420-60c769a6c586` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 48 | false | `golang.org/x/net@v0.0.0-20190724013045-ca1201d0de80` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 49 | false | `golang.org/x/sys@v0.0.0-20190412213103-97732733099d` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 50 | false | `golang.org/x/time@v0.0.0-20191024005414-555d28b269f0` | truth-gap | - | dep line of usr/sbin/dgconsole Go buildinfo (@0x4fd3c4, frpc); third-party module linked into the renamed frpc |
| 51 | false | `github.com/vaughan0/go-ini@v0.0.0-20130923145212-a98ad7ee00ec` | truth-gap | - | dep of frpc (usr/sbin/dgconsole buildinfo) and of sbin/nasips (UPX-unpacked buildinfo) |
| 52 | false | `nasips@-` | vendor | terramaster-tos@4.2.07 | Go main module "nasips" of the UPX-packed vendor program sbin/nasips (in the vendor file list) |
| 53 | false | `sqlite@3.25.2` | truth-gap | - | SQLite amalgamation compiled into sbin/nasips via github.com/mattn/go-sqlite3 v1.10.0 (bundles SQLite 3.25.2); firmbom fingerprint + version string in UPX-unpacked sbin/nasips (not re-verified here) |
| 54 | false | `github.com/fsnotify/fsnotify@v1.4.7` | truth-gap | - | Go buildinfo of sbin/nasips after UPX 3.95 unpacking (packed file: "UPX!" @0xec, "$Id: UPX 3.95" @0x304fd4); firmbom read it from the unpacked sbin/nasips/nasips (not re-verified byte-wise here: no UPX unpacker in this lane) |
| 55 | false | `github.com/mattn/go-sqlite3@v1.10.0` | truth-gap | - | Go buildinfo of sbin/nasips after UPX 3.95 unpacking (packed file: "UPX!" @0xec, "$Id: UPX 3.95" @0x304fd4); firmbom read it from the unpacked sbin/nasips/nasips (not re-verified byte-wise here: no UPX unpacker in this lane) |
| 56 | false | `golang.org/x/sys@v0.0.0-20191020212454-3e7259c5e7c2` | truth-gap | - | Go buildinfo of sbin/nasips after UPX 3.95 unpacking (packed file: "UPX!" @0xec, "$Id: UPX 3.95" @0x304fd4); firmbom read it from the unpacked sbin/nasips/nasips (not re-verified byte-wise here: no UPX unpacker in this lane) |
| 57 | false | `jquery-mousewheel@3.1.3` | truth-gap | - | jquery.datetimepicker.js "Version: 3.1.3" @0xc30e (bundled mousewheel); truth notes it in jquery-datetimepicker but does not list it |
| 58 | false | `swiper@4.4.2` | truth-gap | - | usr/www/store/js/swiper.min.js "Swiper 4.4.2" @0x7 (+ swiper.min.css); usr/www/store not assessed by the truth |
| 59 | false | `vue@2.6.11` | truth-gap | vue@2.6.10 | mnt/bootdev/php7-all.tar (xz) member usr/www/js/lib/vue.min.js "Vue.js v2.6.11"; the truth declared php7-all.tar a copy of the root, but this vue.min.js differs (root copy is v2.5.16): add 2.6.11 as a version alternative |
| 60 | false | `vue@3.4.3` | firmbom-error | vue-router@3.4.3 | usr/www/js/lib/vue-router.min.js "vue-router v3.4.3" @0x8: the vue-router banner/version was attributed to vue |
| 61 | false | `OpenWrt@Chaos Calmer` | duplicate | openwrt@15.05.1 | distribution component emitted 3x (root + 2 initramfs) beside base-files 157.2-r48422 which took the truth entry; version is the codename, image states 15.05.1 in etc/openwrt_version |
| 62 | false | `OpenWrt@Chaos Calmer` | duplicate | openwrt@15.05.1 | distribution component emitted 3x (root + 2 initramfs) beside base-files 157.2-r48422 which took the truth entry; version is the codename, image states 15.05.1 in etc/openwrt_version |
| 63 | false | `OpenWrt@Chaos Calmer` | duplicate | openwrt@15.05.1 | distribution component emitted 3x (root + 2 initramfs) beside base-files 157.2-r48422 which took the truth entry; version is the codename, image states 15.05.1 in etc/openwrt_version |
| 64 | false | `dropbear@2015.67-1` | truth-gap | - | tmp/firmware_{1,2}g.img initramfs (xz cpio @0x940000): opkg "Package: dropbear / Version: 2015.67-1", /usr/sbin/dropbear; dropbear is not in the root fs, truth counted the initramfs only for the kernel |
| 65 | false | `dropbear@2015.67-1` | truth-gap | - | tmp/firmware_{1,2}g.img initramfs (xz cpio @0x940000): opkg "Package: dropbear / Version: 2015.67-1", /usr/sbin/dropbear; dropbear is not in the root fs, truth counted the initramfs only for the kernel |
| 66 | false | `pcre@-` | truth-gap | - | usr/lib/libglib-2.0.so.0.4304.0 has GLib's internal PCRE copy (PCRE messages @0x8cafa ..., no libpcre NEEDED); a separate copy from the matched libpcre 8.37 |
| 67 | false | `gst1-mod-ogg-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 68 | false | `gst1-mod-playback-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 69 | false | `gst1-mod-tcp-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 70 | false | `gst1-mod-theora-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 71 | false | `gst1-mod-typefindfunctions-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 72 | false | `gst1-mod-videoconvert-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 73 | false | `gst1-mod-videorate-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 74 | false | `gst1-mod-videoscale-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 75 | false | `gst1-mod-videotestsrc-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 76 | false | `gst1-mod-volume-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 77 | false | `gst1-mod-vorbis-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 78 | false | `gst1-plugins-base-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg meta package (no files) of the gst1-plugins-base-rtk source group |
| 79 | false | `gstreamer1-plugins-base-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg meta package (no files) of the gst1-plugins-base-rtk source group |
| 80 | false | `iscsitool@1.0.1-1` | vendor | terramaster-tos@4.2.07 | TerraMaster opkg package (truth vendor entry lists it among "7 opkg packages under the vendor licence/paths" and its file) |
| 81 | false | `kmod-flashcache@4.4.18+20181119-1` | duplicate | flashcache@3.1.1 | opkg kmod package of flashcache (truth valt 20181119-1); the truth entry was taken by flashcache-util; version carries the kernel prefix "4.4.18+" |
| 82 | false | `kmod-rtkwifiu-rtl8812au@4c1f528` | duplicate | realtek-rtl8812au@v5.2.20.2_28373.20180619 | opkg package of 8812au.ko; rtl8812au@5.2.20.2... already matched from modinfo |
| 83 | false | `kmod-tos_led@4.4.18-1` | vendor | terramaster-tos@4.2.07 | TerraMaster package tos_led (led_drv_rtd1296.ko in the vendor file list); root + 2 initramfs copies |
| 84 | false | `kmod-tos_led@4.4.18-1` | vendor | terramaster-tos@4.2.07 | TerraMaster package tos_led (led_drv_rtd1296.ko in the vendor file list); root + 2 initramfs copies |
| 85 | false | `kmod-tos_led@4.4.18-1` | vendor | terramaster-tos@4.2.07 | TerraMaster package tos_led (led_drv_rtd1296.ko in the vendor file list); root + 2 initramfs copies |
| 86 | false | `libev@-` | truth-gap | - | usr/lib/libverto.so.0.0 embeds libev (krb5 built-in k5ev): "libev: internal timer heap corruption" @0x53df, no libev.so NEEDED |
| 87 | false | `libavformat@57.56.101` | naming | ffmpeg@3.2.4 | FFmpeg library usr/lib/libavformat.so.57.56.101 (in the truth ffmpeg file list); not a truth alias |
| 88 | false | `libgcc@4.9-linaro-1` | duplicate | gcc@4.9.4 | opkg libgcc (root + 2 initramfs); truth gcc matched by gcc@4.9.4; "4.9-linaro-1" vs truth valt "4.9-linaro" (release suffix -1 blocks the exact tier) |
| 89 | false | `libgcc@4.9-linaro-1` | duplicate | gcc@4.9.4 | opkg libgcc (root + 2 initramfs); truth gcc matched by gcc@4.9.4; "4.9-linaro-1" vs truth valt "4.9-linaro" (release suffix -1 blocks the exact tier) |
| 90 | false | `libgcc@4.9-linaro-1` | duplicate | gcc@4.9.4 | opkg libgcc (root + 2 initramfs); truth gcc matched by gcc@4.9.4; "4.9-linaro-1" vs truth valt "4.9-linaro" (release suffix -1 blocks the exact tier) |
| 91 | false | `libtasn1@3.4.8` | firmbom-error | - | libgnutls.so.30.6.0 embeds GnuTLS's minitasn1 (asn1_* @0xace7d, NEEDED only nettle/hogweed/gmp/libc), but 3.4.8 is the GnuTLS release ("3.4.8" @0xaaf5a), not a libtasn1 release (possible_versions list did not contain it). Embedded libtasn1 itself is a truth gap without version |
| 92 | false | `libgst1allocators-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 93 | false | `libgst1app-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 94 | false | `libgst1audio-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 95 | false | `libgst1fft-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 96 | false | `libgst1pbutils-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 97 | false | `libgst1riff-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 98 | false | `libgst1rtp-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 99 | false | `libgst1rtsp-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 100 | false | `libgst1sdp-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 101 | false | `libgst1tag-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 102 | false | `libgst1video-rtk@1.6.4-1` | naming | gst-plugins-base@1.6.4 | opkg sub-package of Source realtek/realtek/gst1-plugins-base-rtk, Version 1.6.4-1; the truth alias list stops after 8 of the source group's packages (gst1-mod-alsa ... gst1-mod-gio) |
| 103 | false | `libiconv@7` | firmbom-error | - | OpenWrt stub package "libiconv" Version 7 (usr/lib/opkg/info/libiconv.control), whose only file is tmp/.libiconv-placeholder: no GNU libiconv code; real libiconv is libiconv-full 1.11.1 (matched) |
| 104 | false | `libvorbis@1.0` | firmbom-error | - | usr/lib/libmediainfo.so.0.0.0 encoder lookup table "libVorbis I 20000508;1.0 Beta 1/2;..." @0x68943d...: MediaInfo's list of known libVorbis vendor strings, not libvorbis code; 4 versions emitted |
| 105 | false | `libvorbis@1.0.1` | firmbom-error | - | same MediaInfo libVorbis vendor-string table |
| 106 | false | `libvorbis@1.1.0` | firmbom-error | - | same MediaInfo libVorbis vendor-string table |
| 107 | false | `libvorbis@1.2.0` | firmbom-error | - | same MediaInfo libVorbis vendor-string table |
| 108 | false | `libstdcpp@4.9-linaro-1` | duplicate | gcc@4.9.4 | opkg libstdcpp (root + 2 initramfs); truth alias libstdcpp, valt 4.9-linaro; gcc entry already matched |
| 109 | false | `libstdcpp@4.9-linaro-1` | duplicate | gcc@4.9.4 | opkg libstdcpp (root + 2 initramfs); truth alias libstdcpp, valt 4.9-linaro; gcc entry already matched |
| 110 | false | `libstdcpp@4.9-linaro-1` | duplicate | gcc@4.9.4 | opkg libstdcpp (root + 2 initramfs); truth alias libstdcpp, valt 4.9-linaro; gcc entry already matched |
| 111 | false | `libtirpc@0.2.3-1` | truth-gap | - | tmp/firmware_{1,2}g.img initramfs (xz cpio @0x940000): opkg "Package: libtirpc / Version: 0.2.3-1" (libtirpc.so.1.0.10), an older copy than the root's 1.1.4 |
| 112 | false | `libtirpc@0.2.3-1` | truth-gap | - | tmp/firmware_{1,2}g.img initramfs (xz cpio @0x940000): opkg "Package: libtirpc / Version: 0.2.3-1" (libtirpc.so.1.0.10), an older copy than the root's 1.1.4 |
| 113 | false | `msg-server@1.0.1-1` | vendor | terramaster-tos@4.2.07 | TerraMaster opkg package (truth vendor entry lists it among "7 opkg packages under the vendor licence/paths" and its file) |
| 114 | false | `mtd@21` | duplicate | mtd@- | opkg mtd (2 of 3 copies: root + initramfs); the third copy took the truth entry |
| 115 | false | `mtd@21` | duplicate | mtd@- | opkg mtd (2 of 3 copies: root + initramfs); the third copy took the truth entry |
| 116 | false | `nasips@177` | vendor | terramaster-tos@4.2.07 | tmp/firmware_{1,2}g.img initramfs (xz cpio @0x940000): vendor package nasips Version 177 |
| 117 | false | `nasips@177` | vendor | terramaster-tos@4.2.07 | tmp/firmware_{1,2}g.img initramfs (xz cpio @0x940000): vendor package nasips Version 177 |
| 118 | false | `nginx-rtmp@-` | truth-gap | - | mnt/bootdev/php7-all.tar (xz) member usr/sbin/nginx is built with nginx-rtmp-module (configure "--add-module=...nginx-rtmp-module", rtmp_cmd_play); the root usr/sbin/nginx has no rtmp code - the truth's "copy" assumption is wrong here |
| 119 | false | `open-isns@-` | duplicate | open-isns@0.97 | open-iscsi's bundled libisns in usr/sbin/iscsiadm/iscsid (isns_object_get_key_attrs @0x56190, "libisns"); truth open-isns already matched |
| 120 | false | `openmax@1` | duplicate | realtek-rtd129x-multimedia-sdk@- | truth alias openmax; the entry was taken by kmod-openmax |
| 121 | false | `grub@0.5` | firmbom-error | - | usr/lib/php/fileinfo.so (bundled libmagic magic DB): "GRUB version 0.5.95" @0x358a1a, "GRUB version 0.93 or 1.94", "GRUB version 0.94" ... are file-type descriptions, not GRUB code; 5 versions emitted |
| 122 | false | `grub@0.93` | firmbom-error | - | same libmagic database strings in php fileinfo.so |
| 123 | false | `grub@0.94` | firmbom-error | - | same libmagic database strings in php fileinfo.so |
| 124 | false | `grub@0.95` | firmbom-error | - | same libmagic database strings in php fileinfo.so |
| 125 | false | `grub@0.97` | firmbom-error | - | same libmagic database strings in php fileinfo.so |
| 126 | false | `oniguruma@6.3.0` | truth-gap | - | usr/lib/php/mbstring.so: PHP's bundled Oniguruma ("Oniguruma %d.%d.%d : Copyright (C) 2002" @0x7c3e1, no libonig NEEDED); 6.3.0 from version-call immediates (firmbom) |
| 127 | false | `mysqlnd@5.0.12` | naming | php@7.2.11 | usr/lib/php/mysqlnd.so "mysqlnd 5.0.12-dev - 20150407" @0x2a035: PHP's own MySQL native driver, part of PHP (php7-mod-mysqlnd) |
| 128 | false | `expat@2.1.0` | truth-gap | - | usr/lib/python2.7/lib-dynload/pyexpat.so "expat_2.1.0" @0x20438, no libexpat NEEDED: Python 2.7.9's bundled expat (separate from libexpat 2.2.4) |
| 129 | false | `regcloud@1.1-1` | vendor | terramaster-tos@4.2.07 | TerraMaster opkg package (truth vendor entry lists it among "7 opkg packages under the vendor licence/paths" and its file) |
| 130 | false | `rtk-supplicant@1` | duplicate | realtek-rtd129x-multimedia-sdk@- | truth alias rtk-supplicant; the entry was taken by kmod-openmax |
| 131 | false | `rtk-transcode@1` | duplicate | realtek-rtd129x-multimedia-sdk@- | truth alias rtk-transcode (opkg package without files) |
| 132 | false | `rtkMediaLib@1` | duplicate | realtek-rtd129x-multimedia-sdk@- | truth alias rtkMediaLib |
| 133 | false | `heimdal@-` | truth-gap | - | usr/sbin/samba4_multicall: Samba-bundled Heimdal ("heimdal/lib/hx509/cert.c" @0xb79b83 ...); no release stated |
| 134 | false | `ldb@-` | truth-gap | - | usr/sbin/samba4_multicall: Samba-bundled ldb (ldb_msg_sanity_check @0xa6404, ldb_module_send_referral ...); no release stated |
| 135 | false | `supportlibs@1` | duplicate | realtek-rtd129x-multimedia-sdk@- | truth alias supportlibs |
| 136 | false | `hdparm@9.48` | truth-gap | - | tmp/firmware_{1,2}g.img initramfs (xz cpio @0x940000): usr/sbin/syscontrol (sysstat renamed) also carries hdparm code "get/set hard disk parameters - version v9.48, by Mark Lord." (root syscontrol does not; root sbin/hdparm is 9.45) |
| 137 | false | `sysstat@-` | duplicate | sysstat@11.1.5 | initramfs syscontrol (sysstat renamed, opkg syscontrol 11.1.5-1); sysstat already matched |
| 138 | false | `hdparm@9.48` | truth-gap | - | tmp/firmware_{1,2}g.img initramfs (xz cpio @0x940000): usr/sbin/syscontrol (sysstat renamed) also carries hdparm code "get/set hard disk parameters - version v9.48, by Mark Lord." (root syscontrol does not; root sbin/hdparm is 9.45) |
| 139 | false | `sysstat@-` | duplicate | sysstat@11.1.5 | initramfs syscontrol (sysstat renamed, opkg syscontrol 11.1.5-1); sysstat already matched |
| 140 | false | `tmtools@177` | vendor | terramaster-tos@4.2.07 | TerraMaster opkg package (truth vendor entry lists it among "7 opkg packages under the vendor licence/paths" and its file) |
| 141 | false | `tos_ioctl@1.1-1` | vendor | terramaster-tos@4.2.07 | TerraMaster opkg package (truth vendor entry lists it among "7 opkg packages under the vendor licence/paths" and its file) |
| 142 | false | `tos_ioctl@1.1-1` | vendor | terramaster-tos@4.2.07 | TerraMaster opkg package (truth vendor entry lists it among "7 opkg packages under the vendor licence/paths" and its file) |
| 143 | false | `tos_ioctl@1.1-1` | vendor | terramaster-tos@4.2.07 | TerraMaster opkg package (truth vendor entry lists it among "7 opkg packages under the vendor licence/paths" and its file) |
| 144 | false | `tosconf@1.1-1` | vendor | terramaster-tos@4.2.07 | TerraMaster opkg package (truth vendor entry lists it among "7 opkg packages under the vendor licence/paths" and its file) |
| 145 | false | `u-boot64@3655658-1` | duplicate | u-boot@- | opkg u-boot64 (2 of 3 copies); the third took the truth entry |
| 146 | false | `u-boot64@3655658-1` | duplicate | u-boot@- | opkg u-boot64 (2 of 3 copies); the third took the truth entry |
| 147 | wrong_version | `cryptojs@3.1.2 -> crypto-js@-` | version-unread | cryptojs@3.1.2 | usr/www/js/jquery.js "CryptoJS v3.1.2" @0x3ab92 |
| 148 | wrong_version | `plupload@2.1.0 -> Moxie@1.0.0.0` | firmbom-error | plupload@2.1.0 | Moxie@1.0.0.0 is the .NET AssemblyVersion of Moxie.xap/Moxie.dll (Silverlight shim), not a plupload/moxie release; plupload.full.min.js states the release |
| 149 | wrong_version | `artdialog@4.1.7 -> artDialog@-` | version-unread | artdialog@4.1.7 | jquery-artDialog.js "artDialog 4.1.7" @0x8 (code-directory grouping, banner unread) |
| 150 | wrong_version | `seajs@3.0.3 -> seajs@-` | version-unread | seajs@3.0.3 | usr/www/tos/static/js/lib/seajs/sea.js "Sea.js 3.0.3" @0x4 |
| 151 | wrong_version | `webuploader@0.1.5 -> webuploader@-` | version-unread | webuploader@0.1.5 | webuploader.js "WebUploader 0.1.5" @0x4, "version: '0.1.5'" @0x1d92 |
| 152 | wrong_version | `ztree@3.5.29 -> ztree@-` | version-unread | ztree@3.5.29 | ztree/js/ztree.js "JQuery zTree core v3.5.29" @0x7 |
| 153 | wrong_version | `font-awesome@3.2.1 -> font-awesome@-` | version-unread | font-awesome@3.2.1 | font-awesome/css/font-awesome.css "Font Awesome 3.2.1" @0x8 (firmbom only owned demo.html) |
| 154 | wrong_version | `video.js@7.0.5 -> videojs@-` | version-unread | video.js@7.0.5 | videojs/videojs.js "Video.js 7.0.5" @0x13 |
| 155 | wrong_version | `jquery-datetimepicker@2.1.9 -> jquery.datetimepicker@-` | version-unread | jquery-datetimepicker@2.1.9 | jquery.datetimepicker.js "DateTimePicker plugin v2.1.9" @0x18 |
| 156 | wrong_version | `layer@3.1.1 -> layer@-` | version-unread | layer@3.1.1 | usr/www/wap/static/layer/layer.js "layer-v3.1.1" @0x4, v:"3.1.1" @0x493 |
| 157 | wrong_version | `layui@2.4.3 -> layui@-` | version-unread | layui@2.4.3 | usr/www/wap/static/layui/layui.js "layui-v2.4.3" @0x4 |
| 158 | wrong_version | `formselects@4.0.0.0910 -> formSelects@-` | version-unread | formselects@4.0.0.0910 | usr/www/wap/static/layui/formSelects-v4.js "version: 4.0.0.0910" @0x3b (firmbom grouped formSelects/js/formSelects-v3.js) |
| 159 | unsupported | `email@- -> email@1.1-1` | firmbom-error | email@- | opkg packaging number 1.1-1 reported; usr/bin/email states "3.2.3-git" with "email - By Dean Jones; Version %s" @0x9a1f -> firmbom should read 3.2.3-git, truth should state it too (truth-gap) |
| 160 | unsupported | `mtd@- -> mtd@21` | truth-gap | mtd@- | usr/lib/opkg/info/mtd.control "Version: 21": mtd is OpenWrt's own tool and 21 its only version identifier (truth chose "not stated"); add as version alternative |
| 161 | unsupported | `u-boot@- -> u-boot64@3655658-1` | truth-gap | u-boot@- | opkg u-boot64 "Version: 3655658-1": a source revision id, the same kind of version the truth accepts for fstools/procd/ubus; add as version alternative |
| 162 | unsupported | `zlog@- -> zlog@1` | firmbom-error | zlog@- | opkg packaging number "1" reported; usr/lib/libzlog.so.1.2 states "1.2.12" @0x13ab8 (zlog version string) -> truth gap too (zlog 1.2.12) |
| 163 | unsupported | `gst-omx@- -> gst1-omx-1-2@1` | firmbom-error | gst-omx@- | opkg gst1-omx-1-2 "Version: 1" is a Realtek packaging number, not a gst-omx release |
| 164 | unsupported | `exfat-nofuse@- -> kmod-fs-exfat@4.4.18+git-20181106-1` | truth-gap | exfat-nofuse@- | opkg kmod-fs-exfat "Version: 4.4.18+git-20181106-1" (Source realtek/packages/kernel/exfat-nofuse): git-20181106 identifies the exfat-nofuse snapshot (firmbom should strip the "4.4.18+" kernel prefix) |
| 165 | unsupported | `realtek-rtd129x-multimedia-sdk@- -> kmod-openmax@4.4.18-1` | firmbom-error | realtek-rtd129x-multimedia-sdk@- | kmod-openmax 4.4.18-1 is the kernel package version (Source package/kernel/linux, Depends kernel =4.4.18-1-...) paired to the SDK entry via the openmax alias; not an SDK release |
| 166 | unsupported | `linux-igd@- -> upnpd@1.1-1` | firmbom-error | linux-igd@- | opkg upnpd "Version: 1.1-1" is a vendor packaging number; usr/sbin/upnpd states no release |

## Counts

| category | false | wrong_version | unsupported | total |
|---|---|---|---|---|
| firmbom-error | 14 | 1 | 5 | 20 |
| truth-gap | 56 | 0 | 3 | 59 |
| naming | 33 | 0 | 0 | 33 |
| vendor | 14 | 0 | 0 | 14 |
| duplicate | 29 | 0 | 0 | 29 |
| version-unread | 0 | 11 | 0 | 11 |
| unclear | 0 | 0 | 0 | 0 |
| all | 146 | 12 | 8 | 166 |

Notes: truth-gap rows dominate because this image hides third-party code inside vendor programs (dgconsole = renamed frpc 0.30.0
with 21 Go modules; UPX-packed nasips with go-sqlite3/SQLite 3.25.2) and inside other projects (Samba's Heimdal/ldb, GLib's PCRE,
Python's expat and zlib-in-wininst, krb5's libev, PHP's oniguruma, redis deps), and because the truth scoped out the
tmp/firmware_*.img initramfs (dropbear 2015.67, libtirpc 0.2.3, hdparm 9.48 live only there) and mnt/bootdev/php7-all.tar
(its nginx has nginx-rtmp-module and its vue.min.js is 2.6.11, unlike the root copies). Truth-side fixes also worth making:
nut version 2.7.4 (libupsclient.pc), zlog 1.2.12, email 3.2.3-git, the gst-plugins-base alias list (capped at 8 packages),
ffmpeg alias libavformat, linux-backports alias compat.

## firmbom-error patterns that look general (most important first)

1. **Version strings of a different thing taken as the component's version.** vue@3.4.3 from the vue-router banner in
   vue-router.min.js; libtasn1@3.4.8 = GnuTLS release in libgnutls; Moxie@1.0.0.0 = .NET AssemblyVersion instead of the
   plupload/moxie release. Guard: a version token must be bound to the component's own name in the same banner/record.
2. **Lookup tables and magic databases read as embedded code.** grub 0.5/0.93/0.94/0.95/0.97 from libmagic's database inside
   php fileinfo.so; libvorbis 1.0/1.0.1/1.1.0/1.2.0 from MediaInfo's table of libVorbis vendor strings. Any image with
   libmagic/file, MediaInfo, ffprobe-like identifiers will repeat this. Also: emitting one component per candidate version when
   version_ambiguous is set multiplies the damage (9 false IDs from 2 signatures).
3. **opkg packaging numbers reported as upstream versions.** email 1.1-1 (binary says 3.2.3-git), zlog 1 (library says 1.2.12),
   gst1-omx-1-2 1, upnpd 1.1-1, kmod-openmax 4.4.18-1 (kernel package version), kmod-* "4.4.18+" kernel prefixes, libiconv 7
   (OpenWrt stub whose only file is a placeholder - should not be a component at all). Prefer the binary's own version string
   when the ipk Source path is vendor-local (realtek/..., package/utils/...) and drop stub/meta packages with no code.
4. **Unmerged duplicates across identical copies and evidence paths.** Same package from root + two nested initramfs copies
   (libgcc/libstdcpp/u-boot64/mtd/tos_ioctl/kmod-tos_led/OpenWrt x3); .ko-derived versionless kmod-<module> beside the opkg kmod
   package that owns the same file; glibc@- beside glibc 2.19; one EXE emitted twice (Inno metadata + PE versioninfo). Merge by
   (name, version) across copies and by owned file before emitting.
5. **Wrong project name for a bundled Lua module.** redis's "lua-cmsgpack 0.4.0" reported as msgpack-c 0.4.0 (also costs the
   lua-cmsgpack hit). The _NAME/_VERSION pair is right next to the version; the signature should name the Lua binding.
6. **Version not read for code-directory groupings of web libraries** (11 version-unread: artDialog, Sea.js, WebUploader,
   zTree, Font Awesome, video.js, datetimepicker, layer, layui, formSelects, CryptoJS inside jquery.js). All have a banner at
   offset < 0x40 of the main .js/.css; the grouping logic names the directory but never runs the banner reader over it.
7. **Opkg sub-packages with no upstream identity get through as identities** (gst1-mod-*-rtk, libgst1*-rtk, meta packages
   gst1-plugins-base-rtk / gstreamer1-plugins-base-rtk with no files). Mostly a truth alias cap here, but firmbom could fold
   sub-packages onto their opkg Source group (source_package is already in the properties).
