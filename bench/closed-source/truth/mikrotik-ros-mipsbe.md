# Ground truth: mikrotik-ros-mipsbe — MikroTik RouterOS 7.16.2 system package (MIPS BE)

Image: `unpack\mikrotik-ros-mipsbe\pkg\routeros-7.16.2-mipsbe.npk` (10,611,907 bytes). Rootfs (squashfs @0x1000) extracted to
`~/cc/mikrotik-ros-mipsbe/rootfs` (558 files, 32 symlinks). Assessed blind (no firmbom, no scans/).
Scripts: `work\assess-C\npk.py`, `npkfc.py`, `m1.sh … m13.sh`, `elfmap.py`, `gen_mt.py`.

## NPK container layout (parsed with npk.py)

Header: magic `0xbad0f11e`, u32 payload size 10,611,899. Parts are `u16 type, u32 size, data`:

| offset | type | part | size | content |
|---|---|---|---|---|
| 0x8 | 25 | (copyright / empty) | 0 | — |
| 0xe | 1 | PartInfo | 36 | name `system`, version bytes `02 66 10 07` (= 7.16.2, stable), build time 0x6745ba84 (2024-11-26) |
| 0x38 | 24 | Channel | 6 | `stable` |
| 0x44 | 16 | Architecture | 4 | `mips` |
| 0x4e | 2 | PartDescription | 46 | `Main package with most of services and drivers` |
| 0x82 | 23 | Digest | 40 | `ccaf2114d12789d7ccbb69036697126ff8087577` (hex text, SHA-1 length) |
| 0xb0 | 3 | Dependencies | 2 | empty |
| 0xb8 | 22 | ZeroPadding | 3900 | aligns the squashfs to 0x1000 |
| 0xffa | 21 | SquashFS | 9,035,776 | squashfs 4.0 at 0x1000 = the rootfs above |
| 0x89f000 | 7 | (unknown, 1 byte) | 1 | `\n` |
| 0x89f007 | 4 | **FileContainer** | 1,571,877 | zlib stream (1,571,631 bytes inflated) of file records: `bin/bash` (13,148 B ELF), `boot/` (dir), `boot/kernel` (1,558,300 B ELF), `UPGRADED` (32 B) |
| 0xa1ec32 | 9 | Signature | 132 | binary signature blob (not code) |
| 0xa1ecbc | 16 | Architecture | 1 | `I` |

So the kernel is **not** in the squashfs: it is `boot/kernel` inside the FileContainer part. That ELF (entry 0x80000000) has a
0x2e20-byte `.text` loader stub plus a section named `initrd` holding two xz streams: @0x12ea4 the kernel (4,405,196 bytes
decompressed) and @0x169ea4 an initramfs cpio (203,264 bytes) containing only a static `/init` (202,480 B, `GCC: (GNU) 11.1.0`,
MikroTik first-stage: mounts the squashfs). A `kernparm` section holds `root=/dev/ram0`. `bin/bash` is a 13 KB static MikroTik
stub (`installed first stage`, `/var/pckg/`, `/ram/`), not GNU bash.

Paths from the FileContainer are written `npk:FileContainer/<path>` in truth:files.

## Inventory

393 ELF objects in the squashfs (116 programs/.so/.p plugins, 277 `.ko`; only sbin/nandfix is static), plus the FileContainer ELFs,
22 firmware blobs in /etc, + 2 ELFs and the embedded initrd in the FileContainer. Everything else is web UI, console `.mem`
databases, `.x3` config schema, scripts and images (not code objects).

## Third-party components

| component | version | files | evidence |
|---|---|---|---|
| linux | 5.6.3 | npk:FileContainer/boot/kernel + 212 modules | decompressed kernel: `Linux version 5.6.3 (agent@cicd-a09.mt.lv) (gcc version 11.1.0 (GCC)) #2 Tue Nov 26 12:44:39 UTC 2024`; modules in `lib/modules/5.6.3` with `vermagic=5.6.3 mod_unload MIPS32_R2 32BIT` |
| musl | 1.1.6 | lib/libc.so (also PT_INTERP of every program) | `musl libc`, `Version %s`, `Dynamic Program Loader` (ldd banner), version string `1.1.6` next to dynamic-linker strings (`/proc/self/fd/`, `Invalid library handle %p`); exports `__libc_get_version` |
| zlib | 1.2.3 | lib/libz.so | ` deflate 1.2.3 Copyright 1995-2005 Jean-loup Gailly `, ` inflate 1.2.3 Copyright 1995-2005 Mark Adler ` |
| e2fsprogs | 1.46.5 | sbin/mke2fs | `EXT2FS Library version 1.46.5`, `1.46.5`, `30-Dec-2021`, `../../../../e2fsprogs/lib/support/quotaio.c` |
| exfat-utils | 1.4.0 | bin/mkexfatfs | `mkexfatfs %s` + `1.4.0`, `Copyright (C) 2011-2023  Andrew Nayenko` (relan/exfat) |
| openssl (static-embedded) | not stated | nova/bin/cerm, bndl/wifi/nova/bin/ww2 | `You need to read the OpenSSL FAQ, http://www.openssl.org/support/faq.html`, `OpenSSL RSA method`, `OpenSSL X9.42 DH method`, `OpenSSL CMAC method`, `RSA_PKCS1_SSLeay`, `RAND_SSLeay`, source names `bn_lib.c`, `ec_ameth.c`, `tasn_new.c`…, API names `CRYPTO_THREADID_set_pointer`, `CRYPTO_get_dynlock_value`, `EVP_MD_CTX_cleanup`, OBJ names `setct-AcqCardCodeMsg` |
| qrcodegen (static-embedded) | not stated | lib/libumsg.so | exports `qrcodegen_encodeSegmentsAdvanced`, `qrcodegen_getSize`, `qrcodegen_getModule`; asserts `qrcodegen_VERSION_MIN <= version && version <= qrcodegen_VERSION_MAX` (Nayuki QR Code generator, C) |
| xt_tls | not stated | lib/modules/5.6.3/net/netfilter/xt_tls.ko | modinfo `description=Xtables: TLS (SNI) matching`, `author=Nils Andreas Svee <nils@stokkdalen.no>` |
| imq | not stated | lib/modules/5.6.3/drivers/net/imq.ko | `imq.c`, `imq%d`, `imq_reinject skb->destructor:%pS`, `per_cpu_imq_depth` (medium) |
| l7-filter | not stated | lib/modules/5.6.3/net/netfilter/xt_layer7.ko | `layer7 match failed, regexp too complex (%s)`, `layer7: could not get pattern`, Spencer regexp errors (medium) |
| patch-o-matic-ng | not stated | net/ipv4/netfilter/ipt_TARPIT.ko, ipt_psd.ko | TARPIT `author=Aaron Hopkins <tools@die.net>`; psd `author=Dennis Koslowski <koslowski@astaro.com>`, `netfilter PSD loaded - (c) astaro AG` (medium) |

OpenSSL version: no `OpenSSL x.y.z` banner is linked in (SSLeay_version not pulled in). The API set pins the 1.0.2 series
(X9.42 DH method appeared in 1.0.2; CRYPTO_THREADID/dynlocks were removed in 1.1.0), recorded only as
`truth:external_version_hint`, not as version. libucrypto.so is *not* OpenSSL (MikroTik C++ classes `BigNum`, `AES256`,
`X509Certificate`, `ECSRP`, no OpenSSL identifiers). libuhttp.so calls deflate/inflate via libz.so (UND symbols; the `1.2.3`
string there is the ZLIB_VERSION argument of deflateInit_) — not an embedded copy.

### Kernel module attribution

All 277 modules carry `intree=Y` (MikroTik builds its own drivers inside its kernel tree).
- `linux` (212): the 200 modules under upstream paths `*/kernel/*` (lib/modules/5.6.3/kernel/**, bndl/ppp/.../kernel/drivers/net/ppp/*,
  bndl/security/.../kernel/{crypto,net}/*), plus 12 MikroTik-path copies/forks of upstream kernel drivers identified by upstream
  modinfo authorship or upstream module names: fp_usbnet (usbnet/cdc/rndis/asix/mcs7830, David Brownell, David Hollis),
  mbim (qmi_wwan/cdc_mbim/cdc_ncm/cdc-wdm), via-velocity, vxlan2 (Stephen Hemminger), bridge2_netfilter (Bart De Schuymer),
  prestera_8250 (Synopsys DW 8250, Jamie Iles), misc/ulog (Harald Welte), ipt_SAME (Martin Josefsson), lte_gct_eth/lte_gct_tty
  (GCT LTE driver), cls_fw, sch_sfq.
- third-party out-of-tree projects: xt_tls, imq, l7-filter (xt_layer7), patch-o-matic-ng (ipt_TARPIT, ipt_psd) — see table.
- vendor (60): the remaining modules in lib/modules/5.6.3/{drivers,misc,net} and bndl/{hotspot,ppp}/lib/modules/5.6.3/{misc,net}
  (rb, flash, poe_*, fan*, lcd, romon, mesh, bridge2 (version=2.3), sch_pcq, cls_linear, packet_hook, switch, ag7100/ag7240,
  ath8327, aths16, music_*, prestera_dx_mac, sstp, ovpn, pppoefp, l2tp, pptp, unicl, xt_ein, xt_misc, *_snif, *_ulog, …).

## Vendor components (MikroTik)

| component | files |
|---|---|
| mikrotik routeros core (nova programs) | 76 nova/bin/* daemons (net, route, sys2, parser, cerm, www, ssld, …), bin/catlog, bin/pakp, sbin/sysinit, sbin/nandfix (static), nova/lib/profiler/system.p, npk:FileContainer/bin/bash |
| mikrotik routeros libraries | lib/libuc++.so, libumsg.so, libubox.so, libucrypto.so, libuhttp.so, libwww.so, libjson.so, libxml.so, libuxml++.so, libufiber.so, librappsup.so, liburadius.so, libeap.so |
| bundles advanced-tools / dhcp / hotspot / ipv6 / ppp / security / wifi | bndl/*/nova/bin/*, bndl/dhcp/lib/libudhcp.so, bndl/ppp/nova/lib/profiler/ppp.p (radvd and ssh here are MikroTik implementations: `/nova/store/radvd/*`, `SSH-2.0-ROSSSH`) |
| mikrotik kernel modules | 60 modules listed above |
| boot loader stub and initrd init | boot/kernel `.text` stub; initramfs `/init` |
| routerboot firmware | etc/*-7.16.2.fwf (15: ar7100, ar7240, ar9330(L), ar9340(L), ar9344(L), qca8513(L), qca8719L, qca9531(L), qca9550(L)); each embeds `7.16.2` |
| peripheral MCU firmware | etc/fan_i2c.stm32 (`CCR2016`), etc/poe-pse-proxy.stm32 (`CRS354_proxy`), etc/pse-ch4-RB960.samd20, pse-ch8-CRS112.samd20, pse-ch8-CRS328.samd20, etc/stm8_hw_monitor.bin, etc/poeio.atflash |

Banner sweep over all non-module ELFs (OpenSSL/wolfSSL/mbedTLS/curl/zlib/busybox/uClibc/dropbear/OpenSSH/lwIP/sqlite/lua/expat/
pcre/hostapd/wpa_supplicant/strongswan/racoon…) found nothing else unambiguous. Notes on rejected hints: `KAME/racoon`,
`racoon / IPsec-tools` in bndl/security/nova/bin/ipsec are IKE vendor-ID names (interop), not code; `OpenVPN master secret`
in ppp is protocol label; `aes128-gcm@openssh.com` in ssh is an algorithm name; no BusyBox binary exists (the `busybox` hit is a
profiler name in system.p). The web/help pages (`openssl.html`, `openssh.html`, `freetype.html`, `net-snmp.html`, `racoon.html`,
`zerotier.txt`…) are license texts shared across all RouterOS packages; they are not evidence of code in this package.

## Medium-confidence components

- `imq`, `l7-filter`, `patch-o-matic-ng`: third-party kernel code identified by distinctive identifiers/authorship only; the
  image names no upstream project release, and the exact upstream (patch-o-matic-ng vs xtables-addons for TARPIT/psd) is not stated.

## Counts

24 components: 11 third-party (linux 5.6.3, musl 1.1.6, zlib 1.2.3, e2fsprogs 1.46.5, exfat-utils 1.4.0, openssl [static],
qrcodegen [static], xt_tls, imq, l7-filter, patch-o-matic-ng) and 13 vendor.
