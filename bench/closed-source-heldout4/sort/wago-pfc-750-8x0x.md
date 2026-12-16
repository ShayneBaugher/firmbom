# wago-pfc-750-8x0x: sorting firmbom's false identities and version errors

Run: `D:\firmbom-work\ho2-runs\h4-main\wago-pfc-750-8x0x` (score: 15 false identities, 39 wrong versions, 0 unsupported).
Paths below are relative to the rootfs (`x\rootfs`, = root.tar.gz root) unless they start with `barebox.bin`/`mlo` (RAUC bundle root, `x\bundle`).

**Root cause behind most version errors:** firmbom read no package database in this image (scan.json has no
package evidence at all; 329 "unattributed" evidence entries). PTXdist moves the opkg database:
`etc/opkg/opkg.conf` says `option status_file /usr/share/opkg/status` and `option info_dir /usr/share/opkg/info`
(comment: "move away the ipkg database from the default /var/lib/opkg to a r/o location"). Both exist:
`usr/share/opkg/status` (standard `Package:/Version:/Status:` stanzas, 302 packages) and `usr/share/opkg/info/*.control`
+ `*.list` (control files use tab after the colon, e.g. `Version:\t1.9.5p2`). Every "version-unread" row below would
have been read from there.

| list | item | category | truth entry | evidence |
|---|---|---|---|---|
| false | barebox@2014.11.0 | firmbom-error | (barebox 2021.10.0 already matched) | The "version" is a shell comment in barebox's built-in default environment: barebox.bin.pfc200 -> lzop@0xf8a8 -> nested lzop@0x782e8 (defaultenv) @0x6012: `# firmware loader (in case of am35xx based devices is this # barebox v2014.11.0) is booted`. A comment about another loader, not a barebox build. |
| false | tlsf@- | naming | barebox 2021.10.0 | barebox's own in-tree allocator `common/tlsf.c` (decompressed barebox.bin.pfc200 @0x5c765 `common/tlsf.c`, @0x5cbfe `tlsf_add_pool: Memory must be aligned...`). Part of barebox, not a separate component. |
| false | cpupower@- | firmbom-error | (cpufrequtils 008) | YARA fb_l128_cpupower hit usr/bin/cpufreq-info, which states `cpufrequtils 008: cpufreq-info (C) Dominik Brodowski 2004-2009` (@~0x2b10). cpufrequtils is the predecessor; cpupower is not in the image. |
| false | dosfstools@- | duplicate | dosfstools 4.1 | Lead on usr/sbin/fatlabel, which the matched dosfstools@4.1 component also owns. |
| false | elfutils libelf@- | duplicate | elfutils 0.180 (alias libelf) | YARA fb_l122_libelf lead on usr/lib/libelf-0.180.so, the same file as matched elfutils@0.180. Name "elfutils libelf" (with a space) is a rule label, not a project name. |
| false | glibc@- | duplicate | glibc 2.30 | Second glibc component, unversioned (version_floor 2.4), over ld-2.30.so, libcrypt-2.30.so, libdl-2.30.so, libm-2.30.so, libpthread-2.30.so ... while glibc@2.30 owns ld-2.30.so too. A split that the -2.30.so file names alone should have merged. |
| false | libidn2@- | firmbom-error | - | Fingerprint on usr/lib/libre2.so.9.0.0: 78 features, 0 core, coverage 0.15, margin 0.06. RE2's Unicode tables, not libidn2; nothing libidn2 in the image (no opkg package). |
| false | nanopb@- | truth-gap | (with eclipse-tahu-sparkplug-b 0.9a) | usr/lib/libsparkplug_b.so exports nanopb API: `pb_encode`, `pb_encode_varint`, `pb_decode_varint`, `pb_decode_tag`, ... (dynsym strings @0xf06..). Tahu's C library bundles nanopb. No release stated (no `nanopb-x.y` string). |
| false | libfcgi@- | firmbom-error | (php 7.4.28) | kb:libfcgi hit usr/bin/php7-cgi @0x407a1d `FCGI_MPXS_CONNS` and neighbours `FCGI_ROLE`, `FCGI_WEB_SERVER_ADDRS`, `PHP_FCGI_CHILDREN`: PHP's own main/fastcgi.c (FastCGI protocol constants), not the libfcgi library. |
| false | ppp@- | duplicate | ppp 2.4.8 | Lead on usr/lib/pppd/2.4.8/radius.so beside the matched ppp@2.4.8 (which owns the other pppd/2.4.8 plugins); the path even states 2.4.8. |
| false | protobuf-c@1.3.3 | truth-gap | (none; inside sudo 1.9.5p2) | sudo 1.9 vendors protobuf-c (lib/protobuf-c) for the log-server protocol: usr/bin/sudo @0x98684 `protobuf-c.c ... method_index < service->descriptor->n_methods ... 1.3.3`; fingerprint 24 features/20 core. Component and release are in the image. |
| false | syslog-ng@3.13 | firmbom-error | syslog-ng 3.34.1 (matched by another component) | Version taken from upgrade-warning prose in usr/lib/libsyslog-ng-3.34.so.0.0.0 @0x90e9e `compatibility with configurations below 3.0 was dropped in syslog-ng 3.13`; same file has `... starting with syslog-ng 3.22` @0x92c79, `versions before syslog-ng 3.8` @0xa4f15 (firmbom's version_conflicts 3.14/3.22/3.34/3.8). The file name says 3.34; usr/sbin/syslog-ng was read correctly as 3.34.1. |
| false | hostapd@- | firmbom-error | wpa_supplicant 2.10 (alias hostap) | YARA hostapd matched usr/sbin/wpa_supplicant @0x19de1c (`IE in 3/4 msg does not match with IE in Beacon/ProbeResp`, `Possible downgrade attack detected`): hostap's shared src/rsn_supp code. No hostapd binary in the image. |
| false | zlib@- | truth-gap | (zlib 1.2.11 is libz; this is a second copy) | usr/sbin/pppdump has ppp's in-tree copy of zlib inflate (pppdump/zlib.c): @0xa088 `unknown compression method`, `invalid window size`, `incorrect header check`, `invalid stored block lengths`, `oversubscribed dynamic bit lengths tree`. Real code, no version string; low value (could also be folded into ppp). |
| false | sizzle@2.3.3 | naming | jquery 3.3.1 (alias sizzle) | var/www/wbm/pfc.js @0x67b5 `Sizzle CSS Selector Engine v2.3.3` is inside the jQuery 3.3.1 banner block. jquery is already matched, so the alias pairs with nothing; the release differs so the scorer does not call it a duplicate. |
| wrong_version | ncurses@6.2 -> 6.2.20200212 | truth-gap | ncurses 6.2 | usr/lib/libncursesw.so.6.2 @0x51508 `ncurses 6.2.20200212` (6.2's own release patch date; the truth basis quotes it). Add 6.2.20200212 to truth:version_alternatives. |
| wrong_version | bash@4.4.18 -> 4.4.23 | truth-gap | bash 4.4.18 | usr/bin/bash @0xb6cc9 `@(#)Bash version 4.4.23(1) release GNU`: patch level 23 is built in; opkg says 4.4.18 (PTXdist package version). Truth should state 4.4.23 or list it as an alternative. |
| wrong_version | iproute2@5.7.0 -> 200602 | firmbom-error | iproute2 5.7.0 | usr/sbin/ip @0x5e2c0 `ip utility, iproute2-ss%s` with SNAPSHOT `200602` @0x5e548. firmbom reported the snapshot tag as the version; ss200602 is iproute2 5.7.0 (2020-06-02; from 5.8 iproute2 prints the release). opkg status: `iproute2 5.7.0`. |
| wrong_version | sudo@1.9.5p2 -> 1.3.3 | firmbom-error | sudo 1.9.5p2 | firmbom's version-string took `1.3.3` from the vendored protobuf-c in usr/bin/sudo (@0x98684, next to `protobuf-c.c`). The binary states `sudoers 1.9.5p2` @0x85808; opkg status `sudo 1.9.5p2`. |
| wrong_version | dbus-glib@0.104 -> - | version-unread | dbus-glib 0.104 | usr/share/opkg/status + info/dbus-glib.control `Version: 0.104` (no version in the .so). |
| wrong_version | jsoncpp@1.9.3 -> - | version-unread | jsoncpp 1.9.3 | info/jsoncpp.control `Version: 1.9.3`; file name usr/share/licenses/oss/license.jsoncpp_1.9.3.txt. |
| wrong_version | libbsd@0.8.2 -> - | version-unread | libbsd 0.8.2 | info/libbsd.control `Version: 0.8.2`; file name usr/lib/libbsd.so.0.8.2 (soname version = release for libbsd). |
| wrong_version | libcgroup@0.41 -> - | version-unread | libcgroup 0.41 | info/libcgroup.control `Version: 0.41`; file name usr/lib/libcgroup.so.1.0.41. |
| wrong_version | libconfig@1.7.2 -> - | version-unread | libconfig 1.7.2 | info/libconfig.control `Version: 1.7.2`. |
| wrong_version | libffi@3.3 -> - | version-unread | libffi 3.3 | info/libffi.control `Version: 3.3` (firmbom: fingerprint-ambiguous). |
| wrong_version | libmnl@1.0.4 -> - | version-unread | libmnl 1.0.4 | info/libmnl.control `Version: 1.0.4`. |
| wrong_version | libnftnl@1.1.3 -> - | version-unread | libnftnl 1.1.3 | info/libnftnl.control `Version: 1.1.3`. |
| wrong_version | libnl@3.5.0 -> - | version-unread | libnl 3.5.0 | info/libnl3.control `Version: 3.5.0`; symbol version `libnl_3_5` in usr/lib/libnl-3.so.200.26.0. |
| wrong_version | libqmi@1.24.4 -> - | version-unread | libqmi 1.24.4 | info/libqmi.control `Version: 1.24.4`. |
| wrong_version | libsocketcan@0.0.11 -> - | version-unread | libsocketcan 0.0.11 | info/libsocketcan.control `Version: 0.0.11`. |
| wrong_version | libtirpc@1.2.6 -> - | version-unread | libtirpc 1.2.6 | info/libtirpc.control `Version: 1.2.6`. |
| wrong_version | libusb@1.0.23 -> - | version-unread | libusb 1.0.23 | info/libusb.control `Version: 1.0.23`. |
| wrong_version | linux-pam@1.5.2 -> - | version-unread | linux-pam 1.5.2 | info/pam.control `Version: 1.5.2`. |
| wrong_version | opkg@0.4.1 -> - | version-unread | opkg 0.4.1 | usr/bin/opkg @0x2fa5 `opkg version 0.4.1 (%s)` (firmbom's own evidence points at @0x198c of the same file); info/opkg.control. |
| wrong_version | passwdqc@2.0.2 -> - | version-unread | passwdqc 2.0.2 | info/passwdqc.control `Version: 2.0.2`. |
| wrong_version | popt@1.16 -> - | version-unread | popt 1.16 | info/libpopt.control `Version: 1.16`. |
| wrong_version | re2@2022-02-01 -> - | version-unread | re2 2022-02-01 | usr/lib/libre2.so.9.0.0 @0x52881 build path `build-target/re2-2022-02-01/re2/bitstate.cc`; info/re2.control `Version: 2022+02+01`. |
| wrong_version | rpcbind@1.2.5 -> - | version-unread | rpcbind 1.2.5 | info/rpcbind.control `Version: 1.2.5`. |
| wrong_version | watchdog@5.15 -> - | version-unread | watchdog 5.15 | info/watchdog.control `Version: 5.15`. |
| wrong_version | codesys-control@3.5.17.30 -> codesys-runtime@- | version-unread | codesys-control 3.5.17.30 | firmbom's own hit is usr/bin/codesys3 @0x1cffc8 `CODESYS Control`; the release sits 12 bytes before it: @0x1cffbc `ARM\x003.5.17.30\x00\x00\x00CODESYS Control`. Also info/codesys3.control `Version: 3.5.17.3.0`, libs *.so.5.17.3.0. |
| wrong_version | bootpc@0.64 -> - | version-unread | bootpc 0.64 | usr/sbin/bootpc @0x2c15 `BOOTPclient V0.64`; info/bootpc.control. (firmbom: unattributed file group.) |
| wrong_version | cifx-toolkit@1.2.0.0 -> libcifXToolkit@- | version-unread | cifx-toolkit 1.2.0.0 | usr/lib/libcifXToolkit.so.1.2.0.0 @0xdddd `cifX Toolkit 1.2.0.0`; info/cifxtoolkit.control. (firmbom: unattributed soname group.) |
| wrong_version | dt-utils@2019.01.0 -> libdt-utils@- | version-unread | dt-utils 2019.01.0 | info/dt-utils.control `Version: 2019.01.0`. (unattributed soname group) |
| wrong_version | flex@2.5.39 -> - | version-unread | flex 2.5.39 | info/flex.control `Version: 2.5.39` (libfl.so.2.0.0 states nothing). |
| wrong_version | libnsl@1.2.0 -> - | version-unread | libnsl 1.2.0 | info/libnsl.control `Version: 1.2.0`. (unattributed soname group) |
| wrong_version | mii-diag@2.11 -> - | version-unread | mii-diag 2.11 | usr/sbin/mii-diag @0x51d6 `libmii.c:v2.11 2/28/2005  Donald Becker`; info/mii-diag.control. |
| wrong_version | ntpclient@365 -> - | version-unread | ntpclient 365 | info/ntpclient.control `Version: 365`. |
| wrong_version | qflash@1.0.9 -> - | version-unread | qflash 1.0.9 | info/qflash.control `Version: 1.0.9`. |
| wrong_version | shadow@4.8.1 -> - | version-unread | shadow 4.8.1 | info/shadow.control `Version: 4.8.1`. |
| wrong_version | codesys-v2-runtime@2.4.7.51.1 -> plclinux_rt@- | version-unread | codesys-v2-runtime 2.4.7.51.1 | info/plclinuxrt.control `Version: 2.4.7.51.1` (binary usr/sbin/plclinux_rt @0x69348 `rts version: 2.4.7.56+` is the runtime-port version, not the package's). |
| wrong_version | eclipse-tahu-sparkplug-b@0.9a -> libsparkplug_b@- | version-unread | eclipse-tahu-sparkplug-b 0.9a | info/libsparkplug.control `Version: 0.9a`. |
| wrong_version | protobuf@3.19.4 -> libprotobuf-lite@- | version-unread | protobuf 3.19.4 | file name usr/lib/libprotobuf-lite.so.3.19.4.0; build path @0x58112 `build-target/protobuf-cpp-3.19.4/src/google/protobuf`; info/protobuf.control. |
| wrong_version | sysfsutils@2.1.0 -> libsysfs@- | version-unread | sysfsutils 2.1.0 | info/libsysfs.control `Version: 2.1.0`. |
| wrong_version | unified-automation-ansi-c-sdk@1.9.2 -> libuastack@- | version-unread | unified-automation-ansi-c-sdk 1.9.2 | build paths `build-target/opcuacsdk-1.9.2/src/uastack/...` in usr/lib/libuastack.so @0x113be8 and usr/bin/opcua-server @0x177f53; `1.9.2.463` @0x141b34; info/opcuacsdk.control. |

unsupported_version: none.

## Counts

| category | false (15) | wrong_version (39) | total (54) |
|---|---|---|---|
| firmbom-error | 6 (barebox 2014.11.0, cpupower, libidn2, libfcgi, syslog-ng 3.13, hostapd) | 2 (iproute2, sudo) | 8 |
| version-unread | - | 35 | 35 |
| truth-gap | 3 (nanopb, protobuf-c, zlib in pppdump) | 2 (ncurses, bash) | 5 |
| duplicate | 4 (dosfstools, elfutils libelf, glibc, ppp) | - | 4 |
| naming | 2 (tlsf in barebox, sizzle in jquery) | - | 2 |
| vendor / unclear | 0 | 0 | 0 |

Of the 35 version-unread: the opkg database states all 35; the binary or file name also states it for 13
(opkg, codesys-control, bootpc, cifx-toolkit, mii-diag, re2, protobuf, unified-automation SDK, libbsd, libcgroup,
jsoncpp, libnl (symbol version), codesys-v2 (port version only)); 22 are stated only by the opkg database.
7 of the 35 matched only through truth aliases, under an unattributed file/soname group name (libcifXToolkit,
libdt-utils, plclinux_rt, libsparkplug_b, libprotobuf-lite, libsysfs, libuastack) instead of the project name.

## firmbom-error patterns that look general (most important first)

1. **opkg database at a relocated path not read** (35 version errors here, plus most of the 329 unattributed groups).
   PTXdist images put it in `usr/share/opkg/{status,info/}` and say so in `etc/opkg/opkg.conf`
   (`option status_file`, `option info_dir`). firmbom should honour opkg.conf (`status_file`, `info_dir`, `lists_dir`,
   `dest ... /`) and/or probe `usr/share/opkg`. Every PTXdist product (WAGO, Pengutronix customers, many industrial
   devices) has this layout. Control files use `Field:\t value` (tab, sometimes two spaces before the tab), so the
   parser must tolerate whitespace after the colon.
2. **Version of a vendored library assigned to the host program** (sudo -> protobuf-c's `1.3.3`). The "version
   next to the project's name" heuristic took a bare version literal from a static library inside the binary. A
   version literal adjacent to another project's identity (`protobuf-c.c`) should not be claimed for the host;
   sudo's own `sudoers 1.9.5p2` was in the file.
3. **Versions read from prose/comments/warnings**: barebox `v2014.11.0` from a defaultenv shell comment;
   syslog-ng `3.13` from "dropped in syslog-ng 3.13" upgrade warnings (with 3.8/3.14/3.22 conflicts). When the
   candidates conflict, prefer the one matching the file name (`libsyslog-ng-3.34.so`) or the main binary, and reject
   strings in "before/since/dropped in/starting with <name> X" sentences and in `#` comment lines.
4. **Snapshot tags reported as releases**: iproute2 `ss200602` -> should map to 5.7.0 (iproute2 used
   `iproute2-ssYYMMDD` snapshot tags up to 5.7; a small date->release table fixes all of these).
5. **Rules that hit shared/sibling code**: hostapd on wpa_supplicant (hostap's shared rsn_supp strings), cpupower on
   cpufrequtils (`cpufrequtils 008` string present), libfcgi on PHP's own fastcgi.c (FastCGI protocol constants).
   The rule should require a string unique to the claimed program, or be suppressed when the file's own identity
   (cpufrequtils banner, wpa_supplicant/php already identified on the same file) names another project.
6. **Weak fingerprints emitted as components**: libidn2 on libre2 (0 core features, coverage 0.15, margin 0.06).
   A fingerprint with 0 core features should not produce an identity.
7. **Split / unmerged duplicates without versions**: glibc split into a versioned and an unversioned component over
   the same `*-2.30.so` files; lead components for dosfstools, ppp, "elfutils libelf" on files already owned by the
   versioned component. A lead on a file already owned by a confirmed component of the same project should fold in.
8. **Version beside the name not read**: codesys3 has `3.5.17.30` 12 bytes before the `CODESYS Control` hit that
   firmbom used ("name string without version"); bootpc `BOOTPclient V0.64`, mii-diag `libmii.c:v2.11`,
   `cifX Toolkit 1.2.0.0`, opkg `opkg version 0.4.1`, build paths `build-target/<pkg>-<ver>/` (re2, protobuf,
   opcuacsdk). Build-path `<name>-<version>/` and versioned sonames (libprotobuf-lite.so.3.19.4.0) are cheap wins.
