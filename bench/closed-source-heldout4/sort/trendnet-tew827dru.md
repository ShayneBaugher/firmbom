# trendnet-tew827dru: sorted scoring errors (held-out set 4, run h4-main)

Inputs: truth `truth\trendnet-tew827dru.cdx.json`/`.md`, firmbom `ho2-runs\h4-main\trendnet-tew827dru\sbom.cdx.json`
(+ tree.jsonl), score.json lists (60 false identities, 3 wrong versions, 1 unsupported). Paths below are relative to
`x\rootfs\` unless stated. opkg control files are `usr/lib/opkg/info/<pkg>.control`.

**trl-client check.** firmbom did unpack the UPX-packed `usr/trl-client/trl-client` (tree.jsonl: UPX method LZMA,
5 blocks, checksums verified, 3,942,296-byte inner ELF `usr/trl-client/trl-client/trl-client`). Its nested
c-ares / curl / openssl / zlib all come from that inner ELF. I checked this myself: I decoded the UPX b_info blocks of
the packed file with stdlib `lzma` (raw LZMA1; blocks at 0x127 and 0xef8ca, 3,371,996 + 186,732 bytes) and found
`OpenSSL 1.0.2p  14 Aug 2018`, `CLIENT libcurl 7.61.0`, `libcurl/7.61.0`, `inflate 1.2.11 Copyright 1995-2017 Mark
Adler`, `deflate 1.2.11`, `c-ares/%s` + `1.14.0`, and `Router Limits client`. These four are real, statically linked
libraries that the truth left unassessed.

## Table

| list | item | category | truth entry | evidence |
|---|---|---|---|---|
| false | kmod-xt_layer7@2.21 | truth-gap | (linux / l7-protocols alias netfilter-layer7) | `lib/modules/3.10.14+/xt_layer7.ko` modinfo `version=2.21`, author Matthew Strait / Ethan Sommer: the netfilter-layer7 kernel module, release 2.21. The truth folds the .ko into linux and lists netfilter-layer7 only as an alias of l7-protocols@2009-05-28 (the pattern files). Justifies netfilter-layer7@2.21, or an alias with that version. |
| false | ralink-raeth@- | naming | linux@3.10.14 | Lead from kernel strings `Ralink APSoC Ethernet Driver Initilization.` and `drivers/net/raeth/raether.c` in the kernel at 0x40. The LANE notes say kernel built-ins other than mt_wifi count as linux. |
| false | ralink-sdk-tools@- | naming | mediatek-linux-sdk | Signature over bin/nvram_daemon, bin/ralink_init, lib/libnvram-0.9.28.so, sbin/gpio, sbin/mii_mgr, sbin/reg, sbin/wlan_cmd. These are the truth's mediatek-linux-sdk files (alias ralink-sdk would match the name, but that entry was already paired with kmod-hw_nat). |
| false | c-ares@1.14.0 | truth-gap | (router-limits-client, not assessed) | Inner ELF of UPX `usr/trl-client/trl-client`: `c-ares/%s`, `1.14.0`, ares_destroy.c (verified by independent LZMA decode). |
| false | curl@7.61.0 | truth-gap | (router-limits-client) | Inner trl-client ELF: `CLIENT libcurl 7.61.0`, `libcurl/7.61.0`. This is a second curl next to opkg curl 7.29.0. |
| false | openssl@1.0.2p | truth-gap | (router-limits-client) | Inner trl-client ELF: `OpenSSL 1.0.2p  14 Aug 2018`. This is a second openssl next to opkg 1.0.2g. |
| false | zlib@1.2.11 | truth-gap | (router-limits-client) | Inner trl-client ELF: `inflate 1.2.11 Copyright 1995-2017 Mark Adler`, `deflate 1.2.11`. This is a second zlib next to 1.2.7. |
| false | block-mount@0.2.0-9 | naming | openwrt@12.09-rc1 | block-mount.control `Source: package/block-mount`. It is an OpenWrt core package, and the truth cites it in openwrt's version basis. |
| false | cameo-autofw@1 | vendor | trendnet-tew827dru-firmware | `Source: cameo/feeds/own/cameo-autofw`; sbin/autofw is in the vendor files |
| false | cameo-bulkagent-new@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; sbin/bulkagent, sbin/reg_read in the vendor files |
| false | cameo-cgi@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own/cameo-cgi (web UI CGIs) |
| false | cameo-cmds@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; bin/cli |
| false | cameo-ip6d@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; sbin/ip6d |
| false | cameo-led-mtk@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; sbin/mtk_led |
| false | cameo-libplatform@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; usr/lib/libvct.so |
| false | cameo-libxmo@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; usr/lib/libxmo.so |
| false | cameo-lld2d@1 | naming | lltd-responder@1.2 (alias lld2d) | `Source: cameo/feeds/gpl/cameo-lld2d`; usr/sbin/lld2d is a GPL-feed fork of the upstream program |
| false | cameo-llmnr@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; bin/llmnr |
| false | cameo-minidlna@1.1.3-1 | naming | minidlna@1.1.3 | cameo/feeds/gpl/cameo-minidlna; usr/bin/minidlna. The version is right but the name has a vendor prefix. |
| false | cameo-mldc@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; sbin/mldc |
| false | cameo-mldproxy@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; sbin/mldproxy |
| false | cameo-ndisc@0.9.9-1 | naming | ndisc6@0.9.9 (alias rdnssd) | cameo/feeds/gpl/cameo-ndisc; usr/sbin/rdnssd |
| false | cameo-nmbd@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/gpl/cameo-nmbd. The truth counts this small NetBIOS responder (not Samba) as vendor. |
| false | cameo-ping_watchdog@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; sbin/ping_watchdog |
| false | cameo-proftpd@1.3.4b-1 | naming | proftpd@1.3.4b | cameo/feeds/gpl/cameo-proftpd; usr/sbin/proftpd |
| false | cameo-radvd@1.8.3-1 | naming | radvd@1.8.3 | cameo/feeds/gpl/cameo-radvd; usr/sbin/radvd |
| false | cameo-schedule@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; sbin/cameo-schedule |
| false | cameo-sutil@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; libsutil/libproject/libipv6.so |
| false | cameo-sysupgrade@1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; sbin/cameo_sysupgrade |
| false | cameo-vlan@0.1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/own; usr/sbin/set_vlan |
| false | cameo-wide-dhcpv6-client@20080615-11 | naming | wide-dhcpv6@20080615 | control: `Source: cameo/feeds/gpl/cameo-wide-dhcpv6`, `Description: WIDE-DHCPv6 is an open-source implementation...`; usr/sbin/dhcp6c |
| false | cameo-wide-dhcpv6-control@20080615-11 | naming | wide-dhcpv6@20080615 | same source; usr/sbin/dhcp6ctl |
| false | cameo-wide-dhcpv6-relay@20080615-11 | naming | wide-dhcpv6@20080615 | same source; usr/sbin/dhcp6relay |
| false | cameo-wide-dhcpv6-server@20080615-11 | naming | wide-dhcpv6@20080615 | same source; usr/sbin/dhcp6s |
| false | kmod-cameo-forbid@3.10-1 | vendor | trendnet-tew827dru-firmware | cameo/feeds/gpl/cameo-forbid; ipt_FORBID.ko (the LANE notes name the kmod-cameo-* modules as vendor) |
| false | kmod-cameo-porttrigger@3.10-1 | vendor | trendnet-tew827dru-firmware | ipt_PORTTRIGGER.ko |
| false | kmod-cameo-weburl@3.10-1 | vendor | trendnet-tew827dru-firmware | etc/modules.d/45-cameo-weburl |
| false | kmod-cameo-weburl_support_https@3.10-2 | vendor | trendnet-tew827dru-firmware | ipt_weburl.ko |
| false | nf_conntrack_rtsp@0.6.21 | duplicate | xtables-addons@2.3 (alias nf_conntrack_rtsp) | Nested in kmod-ipt-nathelper-rtsp, which already matched xtables-addons. `nf_conntrack_rtsp v0.6.21 loading` in nf_conntrack_rtsp.ko is the helper's own version, which the truth does not record. |
| false | libavformat@54.29.104 | duplicate | ffmpeg@1.0.1 (alias libavformat) | Nested in libffmpeg-custom, which already matched ffmpeg. `Lavf54.29.104` is the libavformat library version, not the ffmpeg release. |
| false | libpthread@-1 | naming | uclibc@0.9.33.2 | libpthread.control `Version: -1`, `Source: package/toolchain`; lib/libpthread-0.9.33.2.so is in uclibc's files |
| false | librt@-1 | naming | uclibc@0.9.33.2 | same; lib/librt-0.9.33.2.so |
| false | maccalc@1 | naming | openwrt@12.09-rc1 | `Source: package/maccalc` (OpenWrt core utility) |
| false | mii_mgr@1 | naming | mediatek-linux-sdk | `Source: mtk/feeds/user/mii_mgr`; sbin/mii_mgr is in the truth files |
| false | mtd@18.1 | naming | openwrt@12.09-rc1 | `Source: package/mtd`. The truth cites mtd.control in openwrt's version basis. |
| false | mtk-802.1x@1 | naming | mediatek-linux-sdk (alias rt2860apd) | mtk/feeds/user/mtk-802.1x; bin/rt2860apd |
| false | ralink-rtdot1xd@3.0.0.0 | naming | mediatek-linux-sdk (alias rt2860apd) | Nested in mtk-802.1x. bin/rt2860apd states `Ralink DOT1X daemon, version = '%s'` with 3.0.0.0. That is the daemon's own version, not an SDK release. |
| false | mtk-flash@1 | naming | mediatek-linux-sdk | mtk/feeds/user; bin/flash |
| false | mtk-gpio@1 | naming | mediatek-linux-sdk | mtk/feeds/user; sbin/gpio |
| false | mtk-igmpproxy@1 | naming | igmpproxy@0.1-beta2 | `Source: mtk/feeds/user/mtk-igmpproxy`. sbin/igmpproxy states `igmpproxy, Version 0.1 beta2` (per the truth). firmbom kept the opkg name and the opkg version "1". |
| false | mtk-libnvram@1 | naming | mediatek-linux-sdk (alias libnvram) | mtk/feeds/lib; lib/libnvram-0.9.28.so |
| false | mtk-nvram@1 | naming | mediatek-linux-sdk | mtk/feeds/user; bin/nvram_daemon, bin/ralink_init |
| false | mtk-reg@1 | naming | mediatek-linux-sdk | mtk/feeds/user; sbin/reg |
| false | mtk-script@1 | naming | mediatek-linux-sdk | `Source: mtk/feeds/user/mtk-scripts`; sbin/*.sh SDK scripts |
| false | mtk-switch@1 | naming | mediatek-linux-sdk | mtk/feeds/user; bin/switch |
| false | mtk-vendors@1 | naming | mediatek-mt-wifi-driver | `Source: mtk/feeds/mtk-vendors`; etc_ro/Wireless/RT2860AP/*.dat. The truth's mt_wifi version basis cites mtk-vendors.control. |
| false | mtk-wireless-tools@29-5 | naming | wireless-tools@29 | `Source: mtk/feeds/user/mtk-wireless-tools`, Version 29-5. Its correct version was lost because the scorer paired the truth with the unversioned nested child (see wrong_version). |
| false | mtk-wireless@1 | naming | mediatek-linux-sdk | mtk/feeds/user; bin/wifi_scan, lib/libutils.so (truth files) |
| false | resolveip@2 | naming | openwrt@12.09-rc1 | `Source: package/resolveip` (OpenWrt core utility) |
| false | jquery-ui@1.8.16 | truth-gap | jquery-ui@1.8.21 | `usr/share/transmission/web/javascript/jquery/jqueryui-1.8.16.min.js` has `.ui,{version:"1.8.16"`. The truth's jquery-ui entry covers the www/ copies (1.8.21/1.8.11/1.10.3/1.8.7) but not the Transmission web UI copy. Add 1.8.16 as a version alternative or a separate entry. |
| wrong_version | wide-dhcpv6@20080615 -> wide-dhcpv6@- | version-unread | wide-dhcpv6@20080615 | firmbom's wide-dhcpv6 is an unversioned signature lead nested in cameo-wide-dhcpv6-client/-server. The image states `Version: 20080615-11` in cameo-wide-dhcpv6-{client,server,relay,control}.control (firmbom read these, but only onto the parents). |
| wrong_version | wireless-tools@29 -> wireless-tools@- | version-unread | wireless-tools@29 | The unversioned child is nested in mtk-wireless-tools@29-5. The image states 29 in mtk-wireless-tools.control `Version: 29-5`. usr/sbin/iwconfig has only `Wireless-Tools version %d`, so the number is an immediate. |
| wrong_version | d3@3.1.6 -> %D@%C | firmbom-error | d3@3.1.6 | Garbage component `%D@%C` (confirmed, 0.95, no file) from `etc/openwrt_release`, an unexpanded build template: `DISTRIB_ID="%D"`, `DISTRIB_RELEASE="%C"`, `DISTRIB_REVISION="%R"`. The scorer paired it with d3 because both name keys reduce to `d` (`keys('%D')={'d','25d'}`, `keys('d3')={'d','d3js'}`). firmbom also reported no d3 at all, although `www/js/d3.min.js` starts `d3=function(){` and contains `version:"3.1.6"`. |
| unsupported | mediatek-linux-sdk@- -> kmod-hw_nat@3.10-1 | naming | mediatek-linux-sdk (alias hw_nat) | kmod-hw_nat.control `Version: 3.10-1`, `Source: package/kernel`, `Description: MTK HardWare NAT`. The 3.10-1 is the OpenWrt kmod package version (kernel 3.10, release 1), not an SDK release. The truth correctly states none. firmbom should not carry a kmod package version onto a non-kernel project. |

## Counts

| category | false | wrong_version | unsupported | total |
|---|---|---|---|---|
| naming | 31 | 0 | 1 | 32 |
| vendor | 21 | 0 | 0 | 21 |
| truth-gap | 6 | 0 | 0 | 6 |
| duplicate | 2 | 0 | 0 | 2 |
| version-unread | 0 | 2 | 0 | 2 |
| firmbom-error | 0 | 1 | 0 | 1 |
| unclear | 0 | 0 | 0 | 0 |
| **total** | 60 | 3 | 1 | 64 |

Breakdown of naming (31 false): 9 cameo GPL-feed forks (minidlna, proftpd, radvd, ndisc6, lld2d, wide-dhcpv6 x4),
11 MediaTek SDK packages, 3 MTK packages that map to other truth entries (mtk-igmpproxy, mtk-wireless-tools,
mtk-vendors), 1 MTK-SDK-tools signature (ralink-sdk-tools), 4 OpenWrt core packages (block-mount, mtd, maccalc,
resolveip), 2 uClibc toolchain sub-packages (libpthread, librt), and 1 kernel built-in (ralink-raeth).
Truth-gaps (6): 4 libraries statically linked in the UPX-packed trl-client, jquery-ui 1.8.16 in the Transmission web
UI, and netfilter-layer7 2.21 (xt_layer7.ko).

## firmbom-error patterns that look general (most important first)

1. **Unexpanded build-template values taken as an identity.** `etc/openwrt_release` keeps its `%D`/`%C`/`%R`
   placeholders on QSDK/vendor OpenWrt builds. firmbom's openwrt-release parser emits `%D@%C` (tier confirmed).
   Values that are only `%X` / `@VAR@` / `$(...)` placeholders should be rejected. Any OpenWrt-derived image with
   an unsubstituted release file is hit. The scorer's `_base` key collision ('%D' and 'd3' both -> 'd') turned this
   into a wrong version here; elsewhere it is a false identity.
2. **Nested child gets no version from its versioned opkg parent of the same project.** wide-dhcpv6 (inside
   cameo-wide-dhcpv6-*@20080615-11) and wireless-tools (inside mtk-wireless-tools@29-5) stay unversioned. The child
   wins the truth match, so each case costs a wrong version AND a false identity on the parent. Fix: when a signature
   child sits in an opkg package whose Source path / Description names the same project, give the child the parent's
   upstream version or merge the two.
3. **Vendor-feed opkg names are not mapped to their upstream project.** This is a naming bucket, but firmbom could
   fix it. Examples: `cameo-<x>` from cameo/feeds/gpl/cameo-<x>, and `mtk-<x>` from mtk/feeds/user (igmpproxy,
   wireless-tools). The Source path `feeds/gpl/<vendor>-<project>` and the Description already name the project.
   Strip a known vendor-feed prefix when the remainder is a known project. That alone would clear about 11 items
   here, and it recurs on every Cameo/D-Link/TRENDnet and MediaTek-SDK image.
4. **Sub-library or helper versions emitted as separate identities under an already-matched package.** Examples:
   libavformat@54.29.104 (Lavf) under ffmpeg's libffmpeg-custom, and nf_conntrack_rtsp@0.6.21 under
   kmod-ipt-nathelper-rtsp. These should be parts (`firmbom:part_of`) of the parent, not their own identities.
5. **OpenWrt toolchain/core sub-packages reported as their own identities with meaningless versions**: libpthread@-1,
   librt@-1 (uClibc), and block-mount/mtd/maccalc/resolveip (OpenWrt `package/*`). Fold `package/toolchain` into
   uclibc/gcc and OpenWrt-core `package/*` utilities into openwrt.
6. **kmod package version used as a project version**: kmod-hw_nat@3.10-1 is the kernel version, not hw_nat's
   (the unsupported item). Do not version an out-of-tree vendor kmod from its `3.10-N` package version.
7. (Detection gap, not in the error lists) d3.min.js `version:"3.1.6"` was not detected by the web-asset version
   constant rules, though the same rules read jquery-ui's `.ui,{version:"…"`.

The firmbom UPX unpacking of trl-client is correct, and its 4 nested library hits are real (truth-gap, not firmbom
errors).
