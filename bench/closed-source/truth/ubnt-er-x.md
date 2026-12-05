# Ground truth: ubnt-er-x â€” Ubiquiti EdgeRouter X, EdgeOS v2.0.9-hotfix.7

Image: `dl\ubnt-er-x\ER-e50.v2.0.9-hotfix.7.5622731.tar` (members `compat`, `squashfs.tmp` (+md5), `vmlinux.tmp` (+md5), `version.tmp`).
`version.tmp` / `/etc/version`: `EdgeRouter.ER-e50.v2.0.9-hotfix.7.5622731.230615.0857`. Rootfs: squashfs 4.0 xz, extracted to `~/cc/ubnt-er-x/rootfs` (21,791 files).
Assessed blind (no firmbom, no scans/). Scripts: `work\assess-C\u1.sh â€¦ u8.sh`, `elfmap.py`, `gen_ubnt.py`.

## Method

1. `elfmap.py` walked the rootfs and opened every regular file, keeping those with ELF magic: **2,010 ELF objects**
   (programs, `.so`, `.ko`). Each was mapped to its dpkg owner via `/var/lib/dpkg/info/*.list`.
2. `/var/lib/dpkg/status`: **364 installed binary packages**, all `install ok installed` (294 mipsel, 70 all). Per the spec
   exception, each is one component: name = `Package`, version = full `Version` as stated (epoch kept, e.g. `1:1.2.8.dfsg-5+deb9u1`).
   purl `pkg:deb/debian/...` (or `pkg:deb/ubnt/...` for UBNT/Vyatta-built versions `+t56227xx.dev.stretch...`).
3. Files listed by both `busybox` and a real package (diversion leftovers: /bin/grep, /bin/gzip, /bin/sed, /usr/bin/find, xargs,
   diff, cmp, lsof, nsenter, unshare, fallocate, /usr/sbin/ubirename) were attributed to the non-busybox package â€” the bytes are
   GNU grep / gzip / findutils / util-linux 2.29.2 etc., not busybox (checked by strings).
4. Unowned ELF objects: only the 459 in-tree kernel modules under `lib/modules/4.14.54-UBNT/kernel/` (all `intree=Y`) and
   `var/lib/dpkg/info/bash.preinst` (Debian bash's compiled preinst; attributed to `bash`). Nothing under /opt, /usr/sbin/ubnt-*,
   /sbin is unowned â€” all Ubiquiti/Vyatta programs are shipped as dpkg packages.
5. No firmware blobs exist (`find` for *firmware*, *.bin, *.fw found only modules.*.bin index files and udev hwdb.bin).
6. Third-party code hidden inside UBNT packages whose names do not reveal it was split out as separate components (files moved
   from the package component to the nested component; the package component carries `truth:nested_components`).

## Kernel â€” `linux` 4.14.54 (third-party, kernel)

`vmlinux.tmp`: u-boot legacy uImage "Linux Kernel Image", LZMA, load 0x81001000. Skipping the 64-byte header and `lzma -d`
gives 7,536,239 bytes containing:
`Linux version 4.14.54-UBNT (ubnt@a704596799ed) (gcc version 6.3.0 20170516 (Debian 6.3.0-18)) #1 SMP Thu Jun 15 09:00:10 UTC 2023`.
Version recorded as `4.14.54` (the `-UBNT` localversion is a vendor suffix). The MediaTek MT7621 drivers are **built in**, not modules:
strings `mtk_mt7621_sw`, `gsw_mt7621`, `mediatek,mt7621-eth`, `hw_nat`, `IPV4_HNAT`, `HNAT: Reentry packet is untagged frame?`,
`MT7621-NAND`. They are part of the `linux` component. The 459 modules in `lib/modules/4.14.54-UBNT/kernel/` all carry `intree=Y` â†’ `linux`.

## Out-of-tree modules (`lib/modules/4.14.54-UBNT/extra/`, no `intree=Y`)

| module | dpkg owner | attribution | evidence |
|---|---|---|---|
| ipt_NETFLOW.ko | ubnt-platform | **ipt-netflow 2.4** (third-party, own component) | `ipt_NETFLOW 2.4, srcversion %s`; modinfo version=2.4, author=<abc@openwall.com> |
| nf_conntrack_rtsp.ko, nf_nat_rtsp.ko | ubnt-platform | **rtsp-conntrack** (third-party, no version) | modinfo description=RTSP connection tracking module / RTSP network address translation module, author=Tom Marshall |
| tdts.ko | ubnt-platform-priv | **tdts** (third-party, medium) + **zlib 1.2.8** static-embedded | description=TDTS shell module, license=Proprietary; `Engine version: %u.%u.%u` (runtime only); ` inflate 1.2.8 Copyright 1995-2013 Mark Adler `, symbols renamed `tm_z_*` (`tm_z_inflate_copyright`) |
| ipt_ACCT.ko | ubnt-platform | vendor (in package) | author=<jiri.luznicky@ubnt.com>, version=0.1 |
| ubnt_nf_app.ko | ubnt-platform | vendor (in package) | license=GPL, Ubiquiti DPI hook |
| ubnt_platform.ko, ptree.ko, mpls_fwdr.ko | ubnt-platform-priv | vendor (in package) | license=Proprietary |

No separate MediaTek/hw-nat `.ko` exists in this image (HNAT is built into the kernel, see above).

## Third-party code nested in UBNT packages (own components)

| component | version | files | dpkg owner | evidence |
|---|---|---|---|---|
| lighttpd | 1.4.55 | usr/sbin/lighttpd + 13 usr/lib/lighttpd/mod_*.so | ubnt-util | `lighttpd/1.4.55 (ssl) - a light and fast webserver`, `server started (lighttpd/1.4.55)` |
| ebtables | 2.0.10-4 | sbin/ebtables, sbin/ebtables-restore, usr/lib/libebtc.so, 21 libebt*/libebtable*.so | ubnt-platform | libebtc.so: `ebtables v2.0.10-4 (December 2011)` |
| zebos | (not stated) | usr/sbin/{bgpd,imi,imish,ldpd,nsm,oamd,ospf6d,ospfd,ribd,ripd,ripngd,rsvpd} | ubnt-protocols | every daemon: `%% Internal ZebOS Error: Ignored command parameter.`, `/var/run/ZebOS.conf` (IP Infusion ZebOS; no version string) |
| tdts | (not stated) | lib/modules/4.14.54-UBNT/extra/tdts.ko, usr/sbin/tdts_rule_agent | ubnt-platform-priv | see above; tdts_rule_agent: `Signature version: major = %u, minor = %u` |
| zlib (static) | 1.2.8 | inside tdts.ko | ubnt-platform-priv | ` inflate 1.2.8 Copyright 1995-2013 Mark Adler ` |
| ipt-netflow | 2.4 | extra/ipt_NETFLOW.ko | ubnt-platform | see above |
| rtsp-conntrack | (not stated) | extra/nf_conntrack_rtsp.ko, extra/nf_nat_rtsp.ko | ubnt-platform | see above |
| mdns-repeater | (not stated) | usr/sbin/mdns-repeater | ubnt-debian | `Copyright (C) 2011 Darell Tan` |
| rng-tools | 5 | usr/sbin/rngd | ubnt-debian | argp_program_version `rngd 5` |

Not split out (identity already given by package name): iproute (UBNT-built iproute2; binaries say `ip utility, iproute2-ss%s` +
`171113`, i.e. upstream snapshot ss171113, while the package version `1:0.1.18+t5622732...` is UBNT platform versioning â€” recorded
as the dpkg version per spec), vyatta-dhcp3-* (ISC DHCP), vyatta-bash (GNU bash 4.1), vyatta-keepalived (keepalived 1.2.19).
Banner sweep of every ELF in ubnt-util, ubnt-platform(-priv), ubnt-protocols(-cfg), ubnt-udapi-server, udapi-bridge, vyatta-cfg*,
libvyatta-cfg1, ubnt-debian, iproute, vyatta-bash found no other embedded third-party banners (only Boost headers in
templates â€” boost is dynamically linked from libboost-*1.62.0 â€” and libevent/json-c names of dynamically linked libraries).

## Spot-check of the dpkg database against the shipped bytes (29 packages, all consistent)

| package | dpkg version | file | banner in bytes |
|---|---|---|---|
| libc6 | 2.24-11+deb9u4 | lib/mipsel-linux-gnu/libc-2.24.so | `GNU C Library (Debian GLIBC 2.24-11+deb9u4) stable release version 2.24` |
| libssl1.0.2 | 1.0.2u-1~deb9u7 | usr/lib/mipsel-linux-gnu/libcrypto.so.1.0.2 | `OpenSSL 1.0.2u  20 Dec 2019` |
| libssl1.1 / openssl | 1.1.1n-0+deb11u4.ui1 | usr/lib/mipsel-linux-gnu/libcrypto.so.1.1 | `OpenSSL 1.1.1n  15 Mar 2022` |
| openssh-server | 1:7.4p1-10+deb9u7 | usr/sbin/sshd | `OpenSSH_7.4p1 Debian-10+deb9u7` |
| busybox | 9:1.27.2-ubnt1+t5622725... | bin/busybox | `BusyBox v1.27.2 (2023-06-15 08:27:54 UTC)` |
| dnsmasq-base | 2.85-1+t5622725... | usr/sbin/dnsmasq | `dnsmasq-2.85` |
| curl / libcurl3 | 7.52.1-5+deb9u10 | usr/bin/curl, libcurl.so.4.4.0 | `curl 7.52.1 (mipsel-unknown-linux-gnu)`, `libcurl/7.52.1` |
| zlib1g | 1:1.2.8.dfsg-5+deb9u1 | lib/mipsel-linux-gnu/libz.so.1.2.8 | file name |
| strongswan-charon | 5.6.3-1+ubnt1+... | usr/lib/ipsec/charon | `Starting IKE charon daemon (strongSwan 5.6.3, ...)` |
| openvpn | 2.4.7-1~bpo9+1.ubnt1 | usr/sbin/openvpn | `OpenVPN 2.4.7 mipsel-unknown-linux-gnu [SSL (OpenSSL)] ...` |
| squid | 3.5.28+t5622730... | usr/sbin/squid | `3.5.28` |
| ntp | 1:4.2.8p10+dfsg-3+deb9u2 | usr/sbin/ntpd | `ntpd 4.2.8p10@1.3728-o` |
| iptables | 1:1.4.21-ubnt1+... | sbin/xtables-multi | `1.4.21` |
| tcpdump | 4.9.3-1~deb9u1 | usr/sbin/tcpdump | `4.9.3` |
| sudo | 1.8.19p1-2.1+deb9u3 | usr/bin/sudo | `1.8.19p1` |
| bash | 4.4-5 | bin/bash | `4.4` |
| vyatta-bash | 1:4.1-ubnt4+... | bin/vbash | `4.1` |
| vyatta-dhcp3-server | 1:4.1-ESV-R15-ubnt1+... | usr/sbin/dhcpd3 | `Internet Systems Consortium DHCP Server`, `4.1-ESV-R15-P1` (**binary is R15-P1, package says R15**) |
| ppp | 2.4.7-1+1ubnt1+... | sbin/pppd | `2.4.7`, `pppd.so.2.4.7` |
| pppoe | 1:3.12-ubnt1+... | usr/sbin/pppoe | `Roaring Penguin PPPoE Version %s` + `3.12` |
| vyatta-keepalived | 1:1.2.19-ubnt1+... | usr/sbin/keepalived | `Keepalived v1.2.19 (06/15,2023)` |
| libsqlite3-0 | 3.27.2-3~bpo9+1 | libsqlite3.so.0.8.6 | `3.27.2`, `2019-02-25 16:06:06 bd49a827...` |
| libsnmp30 | 5.7.3+dfsg-3+t5622726... | libnetsnmp.so.30.0.3 | `5.7.3` |
| igmpproxy | 1:0.2.1-ubnt1+... | sbin/igmpproxy | `igmpproxy 0.2.1` |
| radvd | 2:2.16-1-ubnt1+... | usr/sbin/radvd | `2.16` |
| conntrack | 2:0.9.14-ubnt1+... | usr/sbin/conntrack | `0.9.14` |
| libpcap0.8 | 1.8.1-3 | libpcap.so.1.8.1 | file name |
| util-linux | 2.29.2-1+deb9u1 | usr/bin/nsenter etc. | `util-linux 2.29.2` |
| iproute | 1:0.1.18+t5622732... | sbin/ip | `iproute2-ss%s` + `171113` (package version is vendor numbering, see above) |

Result: the database matches the shipped bytes; the only discrepancies are the ISC DHCP patch level (R15-P1 in the binary) and
`iproute`, whose dpkg version is UBNT's own numbering rather than the iproute2 release.

## Class assignment of dpkg packages

vendor (45): packages named `vyatta-*`, `ubnt-*`, `libvyatta-cfg1`, `udapi-bridge`, and `ucf` (UBNT stub from source
ubnt-debian) â€” EdgeOS configuration system, CLI, UBNT daemons â€” except `vyatta-dhcp3-{common,client,relay,server}`,
`vyatta-bash`, `vyatta-keepalived`, which are UBNT/Vyatta builds of upstream ISC DHCP, bash and keepalived (third-party).
`ubnt-protocols` stays a vendor package component but all 12 of its ELFs are attributed to `zebos`. All other 319 packages are
third-party (Debian 9 stretch packages, backports, a few Debian 11 security builds such as openssl 1.1.1n, and UBNT rebuilds of
upstream projects like busybox, iptables, squid, dnsmasq, strongswan, openvpn, miniupnpd).
Vendor ELF groups (inside their packages): ubnt-util (ubnt-daemon, ubnt-hal, ubnt-util, ubnt-discover, ubnt-ifctl, ubnt-wlb, â€¦,
jenc), vyatta-cfg (ubnt-cfgd, my_cli_bin, ubnt-fw*, ubnt-tc*, â€¦), libvyatta-cfg1 (libvyatta-cfg.so.1.0.0, Cstore.so),
ubnt-udapi-server, udapi-bridge, ubnt-platform-priv (switch, switch_rtk, ubnt_platform.ko, ptree.ko, mpls_fwdr.ko),
ubnt-platform (ipt_ACCT.ko, ubnt_nf_app.ko), ubnt-protocols-cfg (ubnt_vtysh, ubnt_cfg_utils, check_prefix_boundary),
vyatta-cfg-system, vyatta-conntrack, ubnt-debian (setsystz).

## Medium-confidence components

- `tdts`: the module calls itself "TDTS shell module" and uses `tm_`-prefixed zlib symbols; attribution to Trend Micro's DPI
  engine is by identifier convention, not by an explicit vendor string in the image. No version string.

## All dpkg packages (generated)

| package | version | class | ELF files | evidence |
|---|---|---|---|---|
| adduser | 3.115 | third-party | 0 | dpkg status |
| apt | 1.4.10 | third-party | 19 | dpkg status |
| apt-transport-https | 1.4.10 | third-party | 1 | dpkg status |
| at | 3.1.20-3 | third-party | 2 | dpkg status |
| avahi-daemon | 0.6.32-2 | third-party | 1 | dpkg status |
| base-files | 9.9+deb9u13 | third-party | 0 | dpkg status |
| base-passwd | 3.5.43 | third-party | 1 | dpkg status |
| bash | 4.4-5 | third-party | 3 | spot: bin/bash â†’ 4.4 (dist_version) |
| bash-completion | 1:2.1-4.3 | third-party | 0 | dpkg status |
| bcrelay | 1.4.0-10 | third-party | 1 | dpkg status |
| binutils | 9:1.27.2-ubnt1+t5622725.dev.stretch.v2.0.9.663bfa4df | third-party | 0 | dpkg status |
| bridge-utils | 1.5-13+deb9u1 | third-party | 1 | dpkg status |
| bsdmainutils | 9.0.12+nmu1 | third-party | 12 | dpkg status |
| bsdutils | 1:2.29.2-1+deb9u1 | third-party | 5 | dpkg status |
| busybox | 9:1.27.2-ubnt1+t5622725.dev.stretch.v2.0.9.663bfa4df | third-party | 1 | spot: bin/busybox â†’ BusyBox v1.27.2 (2023-06-15 08:27:54 UTC) |
| ca-certificates | 20200601~deb9u1 | third-party | 0 | dpkg status |
| charon-cmd | 5.6.3-1+ubnt1+t5622730.dev.stretch.v2.0.9.dd8ad667f | third-party | 1 | dpkg status |
| conntrack | 2:0.9.14-ubnt1+t5622725.dev.stretch.v2.0.9.c0a8b8a | third-party | 1 | spot: usr/sbin/conntrack â†’ 0.9.14 |
| coreutils | 9:1.27.2-ubnt1+t5622725.dev.stretch.v2.0.9.663bfa4df | third-party | 0 | dpkg status |
| cron | 3.0pl1-128+deb9u1 | third-party | 2 | dpkg status |
| curl | 7.52.1-5+deb9u10 | third-party | 1 | spot: usr/bin/curl â†’ curl 7.52.1 (mipsel-unknown-linux-gnu) |
| dash | 0.5.8-2.4 | third-party | 1 | dpkg status |
| dbus | 1.10.32-0+deb9u1 | third-party | 8 | dpkg status |
| ddclient | 3.8.3-1.1 | third-party | 0 | dpkg status |
| debconf | 1.5.61 | third-party | 0 | dpkg status |
| debian-archive-keyring | 2017.5+deb9u1 | third-party | 0 | dpkg status |
| debianutils | 4.8.1.1 | third-party | 3 | dpkg status |
| diffutils | 1:3.5-3 | third-party | 4 | dpkg status |
| dmsetup | 2:1.02.137-2 | third-party | 1 | dpkg status |
| dns-root-data | 2019031302~deb9u1 | third-party | 0 | dpkg status |
| dnsmasq | 2.85-1+t5622725.dev.stretch.v2.0.9.hotfix.2.3ad7a4e | third-party | 0 | dpkg status |
| dnsmasq-base | 2.85-1+t5622725.dev.stretch.v2.0.9.hotfix.2.3ad7a4e | third-party | 1 | spot: usr/sbin/dnsmasq â†’ dnsmasq-2.85 |
| dnsmasq-utils | 2.85-1+t5622725.dev.stretch.v2.0.9.hotfix.2.3ad7a4e | third-party | 3 | dpkg status |
| dpkg | 1.18.25 | third-party | 9 | dpkg status |
| e2fslibs | 1.43.4-2+deb9u1 | third-party | 2 | dpkg status |
| e2fsprogs | 1.43.4-2+deb9u1 | third-party | 17 | dpkg status |
| etherwake | 1.09-4+b1 | third-party | 1 | dpkg status |
| ethtool | 1:4.8-1+b1 | third-party | 1 | dpkg status |
| findutils | 4.6.0+git+20161106-2 | third-party | 2 | dpkg status |
| fping | 3.15-1 | third-party | 2 | dpkg status |
| gawk | 1:4.1.4+dfsg-1 | third-party | 15 | dpkg status |
| gcc-4.8-base | 4.8.4-1 | third-party | 0 | dpkg status |
| gcc-4.9-base | 4.9.2-10+deb8u1 | third-party | 0 | dpkg status |
| gcc-6-base | 6.3.0-18+deb9u1 | third-party | 0 | dpkg status |
| gnupg | 2.1.18-8~deb9u4 | third-party | 6 | dpkg status |
| gnupg-agent | 2.1.18-8~deb9u4 | third-party | 6 | dpkg status |
| gpgv | 2.1.18-8~deb9u4 | third-party | 1 | dpkg status |
| grep | 3.3-1~bpo9+1 | third-party | 1 | dpkg status |
| gzip | 1.6-5+b1 | third-party | 1 | dpkg status |
| hostname | 3.18+b1 | third-party | 0 | dpkg status |
| ifupdown | 0.8.19 | third-party | 1 | dpkg status |
| igmpproxy | 1:0.2.1-ubnt1+t5622725.dev.stretch.v2.0.9.4dea0a9 | third-party | 1 | spot: sbin/igmpproxy â†’ igmpproxy 0.2.1 |
| init | 1.56~bpo9+1 | third-party | 0 | dpkg status |
| init-system-helpers | 1.56~bpo9+1 | third-party | 0 | dpkg status |
| initscripts | 2.88dsf-59.9 | third-party | 0 | dpkg status |
| insserv | 1.14.0-5.4+b1 | third-party | 1 | dpkg status |
| iperf | 2.0.9+dfsg1-1 | third-party | 1 | dpkg status |
| iperf3 | 3.6-2 | third-party | 1 | dpkg status |
| iproute | 1:0.1.18+t5622732.dev.stretch.v2.0.9.7989d4f0 | third-party | 12 | spot: sbin/ip â†’ "ip utility, iproute2-ss%s" + "171113" (upstream iproute2 snapshot ss171113; package version is UBNT platform versioning) |
| ipset | 6.30-2 | third-party | 1 | dpkg status |
| iptables | 1:1.4.21-ubnt1+t5622725.dev.stretch.v2.0.9.758af1b | third-party | 126 | spot: sbin/xtables-multi â†’ 1.4.21 |
| iputils-ping | 3:20161105-1 | third-party | 1 | dpkg status |
| jq | 1.5+dfsg-1.3 | third-party | 1 | dpkg status |
| kmod | 23-2 | third-party | 1 | dpkg status |
| knot-host | 2.4.0-3+deb9u1 | third-party | 1 | dpkg status |
| less | 481-2.1 | third-party | 3 | dpkg status |
| libacl1 | 2.2.52-3+b1 | third-party | 1 | dpkg status |
| libapparmor1 | 2.11.0-3+deb9u2 | third-party | 1 | dpkg status |
| libapt-pkg5.0 | 1.4.10 | third-party | 1 | dpkg status |
| libassuan0 | 2.5.2-1~bpo9+1 | third-party | 1 | dpkg status |
| libatomic1 | 6.3.0-18+deb9u1 | third-party | 1 | dpkg status |
| libattr1 | 1:2.4.47-2+b2 | third-party | 1 | dpkg status |
| libaudit-common | 1:2.6.7-2 | third-party | 0 | dpkg status |
| libaudit1 | 1:2.6.7-2 | third-party | 1 | dpkg status |
| libavahi-common-data | 0.6.32-2 | third-party | 0 | dpkg status |
| libavahi-common3 | 0.6.32-2 | third-party | 1 | dpkg status |
| libavahi-core7 | 0.6.32-2 | third-party | 1 | dpkg status |
| libblkid1 | 2.29.2-1+deb9u1 | third-party | 1 | dpkg status |
| libboost-filesystem1.62.0 | 1.62.0+dfsg-4 | third-party | 1 | dpkg status |
| libboost-serialization1.62.0 | 1.62.0+dfsg-4 | third-party | 2 | dpkg status |
| libboost-system1.62.0 | 1.62.0+dfsg-4 | third-party | 1 | dpkg status |
| libboost-thread1.62.0 | 1.62.0+dfsg-4 | third-party | 1 | dpkg status |
| libbsd0 | 0.8.3-1 | third-party | 1 | dpkg status |
| libbz2-1.0 | 1.0.6-8.1 | third-party | 1 | dpkg status |
| libc-bin | 2.24-11+deb9u4 | third-party | 10 | dpkg status |
| libc6 | 2.24-11+deb9u4 | third-party | 276 | spot: lib/mipsel-linux-gnu/libc-2.24.so â†’ GNU C Library (Debian GLIBC 2.24-11+deb9u4) stable release version 2.24 |
| libcap-ng0 | 0.7.7-3+b1 | third-party | 1 | dpkg status |
| libcap2 | 1:2.25-1 | third-party | 1 | dpkg status |
| libcap2-bin | 1:2.25-1 | third-party | 4 | dpkg status |
| libcharon-extra-plugins | 5.6.3-1+ubnt1+t5622730.dev.stretch.v2.0.9.dd8ad667f | third-party | 27 | dpkg status |
| libcomerr2 | 1.43.4-2+deb9u1 | third-party | 1 | dpkg status |
| libcrypt-openssl-bignum-perl | 0.07-2 | third-party | 1 | dpkg status |
| libcrypt-openssl-rsa-perl | 0.28-5 | third-party | 1 | dpkg status |
| libcryptsetup4 | 2:1.7.3-4 | third-party | 1 | dpkg status |
| libcurl3 | 7.52.1-5+deb9u10 | third-party | 1 | spot: usr/lib/mipsel-linux-gnu/libcurl.so.4.4.0 â†’ libcurl/7.52.1 |
| libcurl3-gnutls | 7.52.1-5+deb9u10 | third-party | 1 | dpkg status |
| libdaemon0 | 0.14-6 | third-party | 1 | dpkg status |
| libdb5.3 | 5.3.28-12+deb9u1 | third-party | 1 | dpkg status |
| libdb5.3++ | 5.3.28-12+deb9u1 | third-party | 1 | dpkg status |
| libdbus-1-3 | 1.10.32-0+deb9u1 | third-party | 1 | dpkg status |
| libdebconfclient0 | 0.227 | third-party | 1 | dpkg status |
| libdevmapper1.02.1 | 2:1.02.137-2 | third-party | 1 | dpkg status |
| libdnssec2 | 2.4.0-3+deb9u1 | third-party | 1 | dpkg status |
| libedit2 | 3.1-20160903-3 | third-party | 1 | dpkg status |
| libestr0 | 0.1.10-2 | third-party | 1 | dpkg status |
| libevent-2.0-5 | 2.0.21-stable-3 | third-party | 1 | dpkg status |
| libexpat1 | 2.2.0-2+deb9u3 | third-party | 2 | dpkg status |
| libfastjson4 | 0.99.8-1~bpo9+1 | third-party | 1 | dpkg status |
| libfdisk1 | 2.29.2-1+deb9u1 | third-party | 1 | dpkg status |
| libffi6 | 3.2.1-6 | third-party | 1 | dpkg status |
| libfile-sync-perl | 0.11-2+b3 | third-party | 1 | dpkg status |
| libfreeradius-client2 | 1.1.6-7 | third-party | 1 | dpkg status |
| libgcc1 | 1:6.3.0-18+deb9u1 | third-party | 1 | dpkg status |
| libgcrypt20 | 1.7.6-2+deb9u3 | third-party | 1 | dpkg status |
| libgdbm3 | 1.8.3-14 | third-party | 2 | dpkg status |
| libgmp10 | 2:6.1.2+dfsg-1 | third-party | 1 | dpkg status |
| libgnutls-openssl27 | 3.5.8-5+deb9u5 | third-party | 1 | dpkg status |
| libgnutls30 | 3.5.8-5+deb9u5 | third-party | 1 | dpkg status |
| libgpg-error0 | 1.26-2 | third-party | 1 | dpkg status |
| libgssapi-krb5-2 | 1.15-1+deb9u1 | third-party | 1 | dpkg status |
| libhogweed4 | 3.3-1+b2 | third-party | 1 | dpkg status |
| libidn11 | 1.33-1+deb9u1 | third-party | 1 | dpkg status |
| libidn2-0 | 2.0.5-1~bpo9+1 | third-party | 1 | dpkg status |
| libio-prompt-perl | 0.997004-1 | third-party | 0 | dpkg status |
| libio-socket-ssl-perl | 2.044-1 | third-party | 0 | dpkg status |
| libip4tc0 | 1.6.2-1.1~bpo9+1 | third-party | 1 | dpkg status |
| libiperf0 | 3.6-2 | third-party | 1 | dpkg status |
| libipset3 | 6.30-2 | third-party | 1 | dpkg status |
| libjansson4 | 2.9-1 | third-party | 1 | dpkg status |
| libjq1 | 1.5+dfsg-1.3 | third-party | 1 | dpkg status |
| libjson-c3 | 0.12.1-1.1 | third-party | 1 | dpkg status |
| libjson-perl | 2.90-1 | third-party | 0 | dpkg status |
| libk5crypto3 | 1.15-1+deb9u1 | third-party | 1 | dpkg status |
| libkeyutils1 | 1.5.9-9 | third-party | 1 | dpkg status |
| libkmod2 | 23-2 | third-party | 1 | dpkg status |
| libknot5 | 2.4.0-3+deb9u1 | third-party | 1 | dpkg status |
| libkrb5-3 | 1.15-1+deb9u1 | third-party | 1 | dpkg status |
| libkrb5support0 | 1.15-1+deb9u1 | third-party | 1 | dpkg status |
| libksba8 | 1.3.5-2 | third-party | 1 | dpkg status |
| libldap-2.4-2 | 2.4.47+dfsg-3+deb10u2~bpo9+1 | third-party | 2 | dpkg status |
| libldap-common | 2.4.47+dfsg-3+deb10u2~bpo9+1 | third-party | 0 | dpkg status |
| liblmdb0 | 0.9.18-5 | third-party | 1 | dpkg status |
| liblocale-gettext-perl | 1.07-3+b1 | third-party | 1 | dpkg status |
| liblognorm5 | 2.0.3-1~bpo9+1 | third-party | 1 | dpkg status |
| libltdl7 | 2.4.6-2 | third-party | 1 | dpkg status |
| liblz4-1 | 0.0~r131-2+b1 | third-party | 1 | dpkg status |
| liblzma5 | 5.2.2-1.2+b1 | third-party | 1 | dpkg status |
| liblzo2-2 | 2.08-1.2+b2 | third-party | 1 | dpkg status |
| libmnl0 | 1.0.4-2 | third-party | 1 | dpkg status |
| libmount1 | 2.29.2-1+deb9u1 | third-party | 1 | dpkg status |
| libmpfr4 | 3.1.5-1 | third-party | 1 | dpkg status |
| libncurses5 | 6.0+20161126-1+deb9u2 | third-party | 4 | dpkg status |
| libncursesw5 | 6.0+20161126-1+deb9u2 | third-party | 4 | dpkg status |
| libnet-ssleay-perl | 1.80-1 | third-party | 1 | dpkg status |
| libnetaddr-ip-perl | 4.079+dfsg-1+b1 | third-party | 1 | dpkg status |
| libnetfilter-conntrack3 | 1.0.6-2 | third-party | 1 | dpkg status |
| libnetfilter-log1 | 1.0.1-1.1 | third-party | 2 | dpkg status |
| libnettle6 | 3.3-1+b2 | third-party | 1 | dpkg status |
| libnfnetlink0 | 1.0.1-3 | third-party | 1 | dpkg status |
| libnghttp2-14 | 1.18.1-1+deb9u1 | third-party | 1 | dpkg status |
| libnl-3-200 | 3.4.0-1~bpo9+1 | third-party | 1 | dpkg status |
| libnl-cli-3-200 | 3.4.0-1~bpo9+1 | third-party | 11 | dpkg status |
| libnl-genl-3-200 | 3.4.0-1~bpo9+1 | third-party | 1 | dpkg status |
| libnl-nf-3-200 | 3.4.0-1~bpo9+1 | third-party | 1 | dpkg status |
| libnl-route-3-200 | 3.4.0-1~bpo9+1 | third-party | 1 | dpkg status |
| libnpth0 | 1.3-1 | third-party | 1 | dpkg status |
| libonig4 | 6.1.3-2 | third-party | 1 | dpkg status |
| libopts25 | 1:5.18.12-3 | third-party | 1 | dpkg status |
| libp11-kit0 | 0.23.3-2 | third-party | 1 | dpkg status |
| libpam-modules | 1.1.8-3.6 | third-party | 43 | dpkg status |
| libpam-modules-bin | 1.1.8-3.6 | third-party | 6 | dpkg status |
| libpam-radius-auth | 1.3.16-5 | third-party | 1 | dpkg status |
| libpam-runtime | 1.1.8-3.6 | third-party | 0 | dpkg status |
| libpam-systemd | 232-25+deb9u12 | third-party | 1 | dpkg status |
| libpam0g | 1.1.8-3.6 | third-party | 3 | dpkg status |
| libpcap0.8 | 1.8.1-3 | third-party | 1 | spot: usr/lib/mipsel-linux-gnu/libpcap.so.1.8.1 â†’ file name libpcap.so.1.8.1 |
| libpci3 | 1:3.5.2-1 | third-party | 1 | dpkg status |
| libpcre3 | 2:8.39-3 | third-party | 2 | dpkg status |
| libperl5.24 | 5.24.1-3+deb9u7 | third-party | 57 | dpkg status |
| libpkcs11-helper1 | 1.21-1 | third-party | 1 | dpkg status |
| libpopt0 | 1.16-10+b2 | third-party | 1 | dpkg status |
| libprocps6 | 2:3.3.12-3+deb9u1 | third-party | 1 | dpkg status |
| libpsl5 | 0.17.0-3 | third-party | 1 | dpkg status |
| libpython-stdlib | 2.7.13-2 | third-party | 0 | dpkg status |
| libpython2.7-minimal | 2.7.13-2+deb9u3 | third-party | 0 | dpkg status |
| libpython2.7-stdlib | 2.7.13-2+deb9u3 | third-party | 39 | dpkg status |
| libreadline7 | 7.0-3 | third-party | 2 | dpkg status |
| librtmp1 | 2.4+20151223.gitfa8646d.1-1+b1 | third-party | 1 | dpkg status |
| libsasl2-2 | 2.1.27~101-g0780600+dfsg-3+deb9u1 | third-party | 1 | dpkg status |
| libsasl2-modules-db | 2.1.27~101-g0780600+dfsg-3+deb9u1 | third-party | 1 | dpkg status |
| libsctp1 | 1.0.18+dfsg-1 | third-party | 1 | dpkg status |
| libseccomp2 | 2.3.1-2.1+deb9u1 | third-party | 1 | dpkg status |
| libselinux1 | 2.6-3+b3 | third-party | 1 | dpkg status |
| libsemanage-common | 2.6-2 | third-party | 0 | dpkg status |
| libsemanage1 | 2.6-2 | third-party | 1 | dpkg status |
| libsepol1 | 2.6-2 | third-party | 1 | dpkg status |
| libsigsegv2 | 2.10-5 | third-party | 1 | dpkg status |
| libsmartcols1 | 2.29.2-1+deb9u1 | third-party | 1 | dpkg status |
| libsnmp-base | 5.7.3+dfsg-3+t5622726.dev.stretch.v2.0.9.hotfix.1.4d609bb | third-party | 0 | dpkg status |
| libsnmp30 | 5.7.3+dfsg-3+t5622726.dev.stretch.v2.0.9.hotfix.1.4d609bb | third-party | 6 | spot: usr/lib/mipsel-linux-gnu/libnetsnmp.so.30.0.3 â†’ 5.7.3 |
| libsocket6-perl | 0.27-1+b1 | third-party | 1 | dpkg status |
| libsort-versions-perl | 1.62-1 | third-party | 0 | dpkg status |
| libsqlite3-0 | 3.27.2-3~bpo9+1 | third-party | 1 | spot: usr/lib/mipsel-linux-gnu/libsqlite3.so.0.8.6 â†’ 3.27.2 / 2019-02-25 16:06:06 bd49a827... |
| libss2 | 1.43.4-2+deb9u1 | third-party | 1 | dpkg status |
| libssh2-1 | 1.7.0-1+deb9u1 | third-party | 1 | dpkg status |
| libssl1.0.2 | 1.0.2u-1~deb9u7 | third-party | 14 | spot: usr/lib/mipsel-linux-gnu/libcrypto.so.1.0.2 â†’ OpenSSL 1.0.2u  20 Dec 2019 |
| libssl1.1 | 1.1.1n-0+deb11u4.ui1 | third-party | 4 | spot: usr/lib/mipsel-linux-gnu/libcrypto.so.1.1 â†’ OpenSSL 1.1.1n  15 Mar 2022 |
| libstdc++6 | 6.3.0-18+deb9u1 | third-party | 1 | dpkg status |
| libstrongswan | 5.6.3-1+ubnt1+t5622730.dev.stretch.v2.0.9.dd8ad667f | third-party | 27 | dpkg status |
| libstrongswan-extra-plugins | 5.6.3-1+ubnt1+t5622730.dev.stretch.v2.0.9.dd8ad667f | third-party | 13 | dpkg status |
| libstrongswan-standard-plugins | 5.6.3-1+ubnt1+t5622730.dev.stretch.v2.0.9.dd8ad667f | third-party | 4 | dpkg status |
| libswitch-perl | 2.17-2 | third-party | 0 | dpkg status |
| libsystemd0 | 232-25+deb9u12 | third-party | 1 | dpkg status |
| libtasn1-6 | 4.10-1.1+deb9u1 | third-party | 1 | dpkg status |
| libterm-readkey-perl | 2.37-1 | third-party | 1 | dpkg status |
| libtext-charwidth-perl | 0.04-7+b5 | third-party | 1 | dpkg status |
| libtext-iconv-perl | 1.7-5+b4 | third-party | 1 | dpkg status |
| libtext-wrapi18n-perl | 0.06-7.1 | third-party | 0 | dpkg status |
| libtimedate-perl | 2.3000-2+deb9u1 | third-party | 0 | dpkg status |
| libtinfo5 | 6.0+20161126-1+deb9u2 | third-party | 2 | dpkg status |
| libtree-simple-perl | 1.29-1 | third-party | 0 | dpkg status |
| libudev1 | 232-25+deb9u12 | third-party | 1 | dpkg status |
| libunistring0 | 0.9.6+really0.9.3-0.1 | third-party | 1 | dpkg status |
| libupnp6 | 1:1.6.19+git20160116-1.2+deb9u1.2 | third-party | 3 | dpkg status |
| liburi-perl | 1.71-1 | third-party | 0 | dpkg status |
| libusb-1.0-0 | 2:1.0.21-1 | third-party | 1 | dpkg status |
| libustr-1.0-1 | 1.0.4-6 | third-party | 1 | dpkg status |
| libuuid1 | 2.29.2-1+deb9u1 | third-party | 1 | dpkg status |
| libvyatta-cfg1 | 1:1.0.18+t5622729.dev.stretch.v2.0.9.eb5759b | vendor | 2 | dpkg status |
| libwant-perl | 0.29-1+b1 | third-party | 1 | dpkg status |
| libwrap0 | 7.6.q-26 | third-party | 1 | dpkg status |
| libzscanner1 | 2.4.0-3+deb9u1 | third-party | 1 | dpkg status |
| linux-igd | 1.0+cvs20070630-5+deb9u1 | third-party | 1 | dpkg status |
| lldpd | 1:0.5.5-ubnt3+t5622727.dev.stretch.v2.0.9.0790d7d | third-party | 2 | dpkg status |
| login | 1:4.4-4.1 | third-party | 6 | dpkg status |
| logrotate | 3.11.0-0.1 | third-party | 1 | dpkg status |
| lsb-base | 9.20161125 | third-party | 0 | dpkg status |
| lsof | 4.89+dfsg-0.1 | third-party | 1 | dpkg status |
| mawk | 1.3.3-17+b3 | third-party | 1 | dpkg status |
| memtester | 4.3.0-4+b1 | third-party | 1 | dpkg status |
| mgetty | 1.1.36-3+deb9u1 | third-party | 2 | dpkg status |
| mime-support | 3.60 | third-party | 0 | dpkg status |
| miniupnpd | 1:1.8.20140203-ubnt7+t5622726.dev.stretch.f040a6b | third-party | 3 | dpkg status |
| mount | 2.29.2-1+deb9u1 | third-party | 6 | dpkg status |
| mtd-utils | 1:2.0.0-1 | third-party | 41 | dpkg status |
| mtr-tiny | 0.92-2~bpo9+1 | third-party | 2 | dpkg status |
| multiarch-support | 2.24-11+deb9u4 | third-party | 0 | dpkg status |
| ncurses-base | 6.0+20161126-1+deb9u2 | third-party | 0 | dpkg status |
| ncurses-bin | 6.0+20161126-1+deb9u2 | third-party | 7 | dpkg status |
| ndisc6 | 1.0.3-3 | third-party | 6 | dpkg status |
| net-tools | 1.60+git20161116.90da8a0-1 | third-party | 11 | dpkg status |
| netbase | 5.4 | third-party | 0 | dpkg status |
| netplug | 1:1.2.9-ubnt3+t5622727.dev.stretch.v2.0.9.5396aec | third-party | 1 | dpkg status |
| ntp | 1:4.2.8p10+dfsg-3+deb9u2 | third-party | 6 | spot: usr/sbin/ntpd â†’ ntpd 4.2.8p10@1.3728-o |
| ntpdate | 1:4.2.8p10+dfsg-3+deb9u2 | third-party | 1 | dpkg status |
| openssh-client | 1:7.4p1-10+deb9u7 | third-party | 9 | dpkg status |
| openssh-server | 1:7.4p1-10+deb9u7 | third-party | 1 | spot: usr/sbin/sshd â†’ OpenSSH_7.4p1 Debian-10+deb9u7 |
| openssh-sftp-server | 1:7.4p1-10+deb9u7 | third-party | 1 | dpkg status |
| openssl | 1.1.1n-0+deb11u4.ui1 | third-party | 1 | dpkg status |
| openvpn | 2.4.7-1~bpo9+1.ubnt1 | third-party | 3 | spot: usr/sbin/openvpn â†’ OpenVPN 2.4.7 mipsel-unknown-linux-gnu [SSL (OpenSSL)] ... built on Apr 22 2022 |
| passwd | 1:4.4-4.1 | third-party | 24 | dpkg status |
| perl | 5.24.1-3+deb9u7 | third-party | 0 | dpkg status |
| perl-base | 5.24.1-3+deb9u7 | third-party | 12 | dpkg status |
| perl-modules-5.24 | 5.24.1-3+deb9u7 | third-party | 0 | dpkg status |
| perl-openssl-defaults | 3 | third-party | 0 | dpkg status |
| pinentry-curses | 1.0.0-2 | third-party | 1 | dpkg status |
| pmacct | 1:1.5.0rc1-ubnt4+t5622727.dev.stretch.v2.0.9.2aa504d | third-party | 5 | dpkg status |
| ppp | 2.4.7-1+1ubnt1+t5622727.dev.stretch.v2.0.9.c1e4495 | third-party | 14 | spot: sbin/pppd â†’ pppd version %s / 2.4.7 |
| pppoe | 1:3.12-ubnt1+t5622727.dev.stretch.v2.0.9.3d5159e | third-party | 5 | spot: usr/sbin/pppoe â†’ Roaring Penguin PPPoE Version %s / 3.12 |
| pptp-linux | 1.9.0+ds-1 | third-party | 1 | dpkg status |
| pptpd | 1.4.0-10 | third-party | 3 | dpkg status |
| procps | 2:3.3.12-3+deb9u1 | third-party | 15 | dpkg status |
| psmisc | 22.21-2.1+b2 | third-party | 5 | dpkg status |
| python | 2.7.13-2 | third-party | 0 | dpkg status |
| python-beaker | 1.8.1-1 | third-party | 0 | dpkg status |
| python-flup | 1.0.2-5 | third-party | 0 | dpkg status |
| python-funcsigs | 1.0.2-3 | third-party | 0 | dpkg status |
| python-minimal | 2.7.13-2 | third-party | 0 | dpkg status |
| python2.7 | 2.7.13-2+deb9u3 | third-party | 0 | dpkg status |
| python2.7-minimal | 2.7.13-2+deb9u3 | third-party | 1 | dpkg status |
| radvd | 2:2.16-1-ubnt1+t5622727.dev.stretch.v2.0.9.5ddf009 | third-party | 2 | spot: usr/sbin/radvd â†’ 2.16 |
| readline-common | 7.0-3 | third-party | 0 | dpkg status |
| rsyslog | 8.1901.0-1~bpo9+1 | third-party | 36 | dpkg status |
| sed | 4.4-1 | third-party | 1 | dpkg status |
| sensible-utils | 0.0.9+deb9u1 | third-party | 0 | dpkg status |
| snmp | 5.7.3+dfsg-3+t5622726.dev.stretch.v2.0.9.hotfix.1.4d609bb | third-party | 17 | dpkg status |
| snmpd | 5.7.3+dfsg-3+t5622726.dev.stretch.v2.0.9.hotfix.1.4d609bb | third-party | 1 | dpkg status |
| squid | 3.5.28+t5622730.dev.stretch.v2.0.9.0109949 | third-party | 9 | spot: usr/sbin/squid â†’ 3.5.28 / "Squid Cache: Version %s" |
| squidguard | 1:1.5-4-ubnt1+t5622727.dev.stretch.v2.0.9.1f2942f | third-party | 1 | dpkg status |
| ssh | 1:7.4p1-10+deb9u7 | third-party | 0 | dpkg status |
| ssmtp | 2.64-8+b2 | third-party | 1 | dpkg status |
| startpar | 0.59-3.1 | third-party | 2 | dpkg status |
| strongswan-charon | 5.6.3-1+ubnt1+t5622730.dev.stretch.v2.0.9.dd8ad667f | third-party | 1 | spot: usr/lib/ipsec/charon â†’ Starting IKE charon daemon (strongSwan 5.6.3, ...) |
| strongswan-libcharon | 5.6.3-1+ubnt1+t5622730.dev.stretch.v2.0.9.dd8ad667f | third-party | 5 | dpkg status |
| strongswan-pki | 5.6.3-1+ubnt1+t5622730.dev.stretch.v2.0.9.dd8ad667f | third-party | 1 | dpkg status |
| strongswan-scepclient | 5.6.3-1+ubnt1+t5622730.dev.stretch.v2.0.9.dd8ad667f | third-party | 1 | dpkg status |
| strongswan-starter | 5.6.3-1+ubnt1+t5622730.dev.stretch.v2.0.9.dd8ad667f | third-party | 4 | dpkg status |
| strongswan-swanctl | 5.6.3-1+ubnt1+t5622730.dev.stretch.v2.0.9.dd8ad667f | third-party | 3 | dpkg status |
| sudo | 1.8.19p1-2.1+deb9u3 | third-party | 4 | spot: usr/bin/sudo â†’ 1.8.19p1 |
| systemd | 232-25+deb9u12 | third-party | 69 | dpkg status |
| systemd-sysv | 232-25+deb9u12 | third-party | 0 | dpkg status |
| sysv-rc | 2.88dsf-59.9 | third-party | 0 | dpkg status |
| sysvinit-utils | 2.88dsf-59.9 | third-party | 2 | dpkg status |
| tar | 1.29b-1.1 | third-party | 2 | dpkg status |
| tcpdump | 4.9.3-1~deb9u1 | third-party | 1 | spot: usr/sbin/tcpdump â†’ 4.9.3 |
| tzdata | 2020a-0+deb9u1 | third-party | 0 | dpkg status |
| ubnt-debian | 9:0.1.23+t5622727.dev.stretch.v2.0.9.hotfix.1.79b887e | vendor | 1 | dpkg status ; nested: mdns-repeater,rng-tools |
| ubnt-gui-common | 0.1.9+t5622725.dev.stretch.v2.0.9.a69933c | vendor | 0 | dpkg status |
| ubnt-igmpproxy | 0.1.2+t5622727.dev.stretch.v2.0.9.d1c0fbc | vendor | 0 | dpkg status |
| ubnt-l2tp | 0.1+t5622727.dev.stretch.v2.0.9.6b97136 | vendor | 0 | dpkg status |
| ubnt-platform | 1:0.1.18+t5622732.dev.stretch.v2.0.9.7989d4f0 | vendor | 2 | dpkg status ; nested: rtsp-conntrack,ipt-netflow,ebtables |
| ubnt-platform-priv | 0.1.25+t5622732.dev.stretch.v2.0.9.7df6ecbc | vendor | 5 | dpkg status ; nested: tdts |
| ubnt-pppoe-server | 0.1.13+t5622727.dev.stretch.v2.0.9.1a6c97d | vendor | 0 | dpkg status |
| ubnt-pptp | 0.1.3+t5622727.dev.stretch.v2.0.9.6594c3a | vendor | 0 | dpkg status |
| ubnt-protocols | 0.1.0+t5622728.dev.stretch.v2.0.9.b329287 | vendor | 0 | dpkg status ; nested: zebos |
| ubnt-protocols-cfg | 0.1.2+t5622728.dev.stretch.v2.0.9.b513b281 | vendor | 3 | dpkg status |
| ubnt-protocols-op | 0.1.1+t5622728.dev.stretch.v2.0.9.e49819a | vendor | 0 | dpkg status |
| ubnt-rtr-ui | 0.1.42+t5622725.dev.stretch.76f4f594 | vendor | 0 | dpkg status |
| ubnt-udapi-server | 1.0.1+t5622730.dev.stretch.v2.0.9.8916567 | vendor | 1 | dpkg status |
| ubnt-util | 0.1.31+t5622726.dev.stretch.v2.0.9.84fe6b87 | vendor | 16 | dpkg status ; nested: lighttpd |
| ucf | 9:0.1.23+t5622727.dev.stretch.v2.0.9.hotfix.1.79b887e | vendor | 0 | dpkg status |
| udapi-bridge | 0.27.0-1+t5622728.dev.stretch.f12ba30 | vendor | 1 | dpkg status |
| udev | 232-25+deb9u12 | third-party | 9 | dpkg status |
| usbutils | 1:007-4+deb9u1 | third-party | 2 | dpkg status |
| util-linux | 2.29.2-1+deb9u1 | third-party | 75 | dpkg status |
| uuid-runtime | 2.29.2-1+deb9u1 | third-party | 2 | dpkg status |
| vyatta-bash | 1:4.1-ubnt4+t5622729.dev.stretch.v2.0.9.ef0fa53 | third-party | 1 | spot: bin/vbash â†’ 4.1 (dist_version) |
| vyatta-cfg | 1:1.0.18+t5622729.dev.stretch.v2.0.9.eb5759b | vendor | 15 | dpkg status |
| vyatta-cfg-dhcp-relay | 1:0.11.2+t5622729.dev.stretch.v2.0.9.e496d6b | vendor | 0 | dpkg status |
| vyatta-cfg-dhcp-server | 1:0.13.12+t5622729.dev.stretch.v2.0.9.hotfix.2.dff5dc1 | vendor | 0 | dpkg status |
| vyatta-cfg-firewall | 1:0.14.14+t5622729.dev.stretch.v2.0.9.95f8634 | vendor | 0 | dpkg status |
| vyatta-cfg-op-pppoe | 1:0.12.14+t5622729.dev.stretch.v2.0.9.c7087e1 | vendor | 0 | dpkg status |
| vyatta-cfg-qos | 1:0.16.12+t5622729.dev.stretch.v2.0.9.b7205a4 | vendor | 0 | dpkg status |
| vyatta-cfg-system | 1:0.20.22+t5622729.dev.stretch.b8284d80 | vendor | 3 | dpkg status |
| vyatta-cfg-vpn | 1:0.13.10+t5622729.dev.stretch.v2.0.9.6b59929 | vendor | 0 | dpkg status |
| vyatta-config-mgmt | 1:0.32.4+t5622729.dev.stretch.v2.0.9.b7bba26 | vendor | 0 | dpkg status |
| vyatta-config-migrate | 1:0.14.6+t5622729.dev.stretch.v2.0.9.190b524 | vendor | 0 | dpkg status |
| vyatta-conntrack | 1:0.55.2+t5622729.dev.stretch.v2.0.9.d21a23f | vendor | 1 | dpkg status |
| vyatta-cron | 1:1.0.6+t5622729.dev.stretch.v2.0.9.dac031e | vendor | 0 | dpkg status |
| vyatta-dhcp3-client | 1:4.1-ESV-R15-ubnt1+t5622729.dev.stretch.v2.0.9.24c30f9 | third-party | 1 | dpkg status |
| vyatta-dhcp3-common | 1:4.1-ESV-R15-ubnt1+t5622729.dev.stretch.v2.0.9.24c30f9 | third-party | 1 | dpkg status |
| vyatta-dhcp3-relay | 1:4.1-ESV-R15-ubnt1+t5622729.dev.stretch.v2.0.9.24c30f9 | third-party | 1 | dpkg status |
| vyatta-dhcp3-server | 1:4.1-ESV-R15-ubnt1+t5622729.dev.stretch.v2.0.9.24c30f9 | third-party | 1 | spot: usr/sbin/dhcpd3 â†’ Internet Systems Consortium DHCP Server / 4.1-ESV-R15-P1 (package says R15; binary says R15-P1) |
| vyatta-ipv6-rtradv | 1:0.36.9+t5622729.dev.stretch.v2.0.9.288cd2d | vendor | 0 | dpkg status |
| vyatta-keepalived | 1:1.2.19-ubnt1+t5622729.dev.stretch.v2.0.9.1179648 | third-party | 2 | spot: usr/sbin/keepalived â†’ Keepalived v1.2.19 (06/15,2023) |
| vyatta-lldp | 1:0.21.2+t5622729.dev.stretch.v2.0.9.0d543b2 | vendor | 0 | dpkg status |
| vyatta-nat | 1:0.13.8+t5622730.dev.stretch.v2.0.9.abd4087 | vendor | 0 | dpkg status |
| vyatta-netflow | 1:0.34.5+t5622730.dev.stretch.v2.0.9.25c5bd0 | vendor | 0 | dpkg status |
| vyatta-op | 1:0.14.19+t5622730.dev.stretch.v2.0.9.1e6d827 | vendor | 0 | dpkg status |
| vyatta-op-dhcp-server | 1:0.14.8+t5622730.dev.stretch.v2.0.9.d3f9408 | vendor | 0 | dpkg status |
| vyatta-op-firewall | 1:0.11.4+t5622730.dev.stretch.v2.0.9.af3d95c | vendor | 0 | dpkg status |
| vyatta-op-qos | 1:0.13.4+t5622730.dev.stretch.v2.0.9.5fea2e2 | vendor | 0 | dpkg status |
| vyatta-op-vpn | 1:0.14.4+t5622730.dev.stretch.v2.0.9.527d93d | vendor | 0 | dpkg status |
| vyatta-openvpn | 1:0.3.9+t5622730.dev.stretch.v2.0.9.hotfix.2.21942d7 | vendor | 0 | dpkg status |
| vyatta-ravpn | 1:0.13.12+t5622730.dev.stretch.v2.0.9.d514486 | vendor | 0 | dpkg status |
| vyatta-suspend | 0.1+t5622730.dev.stretch.v2.0.9.7ed31e3 | vendor | 0 | dpkg status |
| vyatta-upnp | 0.2.2+t5622730.dev.stretch.v2.0.9.260fa4b | vendor | 0 | dpkg status |
| vyatta-webproxy | 1:0.3.5+t5622730.dev.stretch.v2.0.9.92e0bc7 | vendor | 0 | dpkg status |
| vyatta-wirelessmodem | 1:0.2.1+t5622730.dev.stretch.v2.0.9.6718f08 | vendor | 0 | dpkg status |
| vyatta-zone | 1:0.11.1+t5622730.dev.stretch.v2.0.9.fa5aff0 | vendor | 0 | dpkg status |
| vyos-vpn-agile | 0.2.7+t5622731.dev.stretch.v2.0.9.0aeb0bd | third-party | 0 | dpkg status |
| wide-dhcpv6-client | 1:20080615-16-ubnt1+t5622730.dev.stretch.v2.0.9.2a8bc1a | third-party | 2 | dpkg status |
| xl2tpd | 1.3.8+dfsg-1 | third-party | 3 | dpkg status |
| zlib1g | 1:1.2.8.dfsg-5+deb9u1 | third-party | 1 | spot: lib/mipsel-linux-gnu/libz.so.1.2.8 â†’ file name libz.so.1.2.8 |
