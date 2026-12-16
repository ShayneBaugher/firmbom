# Ground truth: advantech-icr320x

- Product: Advantech ICR-3200 series (ICR-320x) industrial LTE router, TI AM335x (ARMv7), router firmware 6.6.2 (2026-07-28), platform v3
- Layout: ICR-320x.bin = gzip of a GNU tar holding rootfs (24.6 MB JFFS2 little-endian, zlib/none/rtime nodes; 584 files, 472 symlinks), rootfs.sig (512-byte signature) and ICR-320x.ver. The JFFS2 holds boot/uImage (legacy uImage 'Linux-6.1.175', ARM zImage with gzip payload at +0x7154 and an AM335x DTB). No package database: usr/share/license/firmware/<name>-<version>.txt files name the third-party set, and each was checked against the binaries. Paths are relative to the JFFS2 root.
- Scan target: ICR-320x.bin as downloaded (SHA-256 dd5d6c857df0bb2c6746ab3f582f61857dce4efb0a711d46d4de0cd434f86004).

Summary: 73 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### advantech-icr-firmware @ 6.6.2  (vendor, program, confidence high)
- Files: `usr/bin/cbox`, `usr/bin/abox`, `usr/bin/crash_handler`, `usr/bin/snmptrap`, `usr/lib/libsyscfg.so`, `usr/lib/libsysgnss.so`, `usr/lib/libsyshal.so`, `usr/lib/libsysmod.so`, `usr/lib/libsysnet.so`, `usr/lib/libsyssrv.so`, `usr/lib/libsysutl.so`, `usr/lib/snmp/snmpd.so`, `usr/lib/security/pam_authlog.so`, `usr/sbin/autoupd`, `usr/sbin/bard`, `usr/sbin/dyndnsd`, `usr/sbin/eventsd`, `usr/sbin/l2tpsd`, `usr/sbin/ledd`, `usr/sbin/mhttpd`, `usr/sbin/nmead`, `usr/sbin/portd`, `usr/sbin/pppoesd`, `usr/sbin/pptpsd`, `usr/sbin/watchdog`, `usr/sbin/wgd`, `etc/rc.d/rc.sysinit`, `etc/version`, `usr/lib/os-release`, `usr/share/www/logo.png`
- Version basis: etc/version and usr/lib/os-release 'ICR-320x 6.6.2 (2026-07-28)' (ICR_PLATFORM=v3); ICR-320x.ver in the outer tar '6.6.2 (2026-07-28)'; cbox strings 'Advantech' / 'WebAccess/DMP'; the libsys*.so set and the daemons linking it are Advantech's own (no third-party licence file names them)

### linux @ 6.1.175  (third-party, kernel, confidence high)
- Files: `boot/uImage`, `lib/modules/6.1.175/modules.builtin`, `lib/modules/6.1.175/kernel/net/can/can.ko`, `lib/modules/6.1.175/kernel/drivers/net/can/usb/peak_usb/peak_usb.ko`, `lib/modules/6.1.175/kernel/drivers/net/wireless/ti/wlcore/wlcore_sdio.ko`, `lib/modules/6.1.175/kernel/drivers/bluetooth/btmrvl_sdio.ko`, `lib/modules/6.1.175/kernel/net/netfilter/nf_conntrack_sip.ko`
- Version basis: boot/uImage name 'Linux-6.1.175'; gzip kernel at uImage+0x7154: 'Linux version 6.1.175 (root@localhost) (armv7-linux-gnueabi-gcc (GCC) 7.4.0, GNU ld (GNU Binutils) 2.27) #1 2026-07-28'; module vermagic '6.1.175 mod_unload ARMv7'; usr/share/license/firmware/linux-6.1.175.txt. In-tree WireGuard ('WireGuard 1.0.0 loaded') and the TI AM335x device tree are part of it.

### jool @ 4.1.12  (third-party, kernel, confidence high)
- Files: `sbin/jool`, `boot/uImage`
- Version basis: kernel strings 'Jool v4.1.12.0 module inserted.' (built into the kernel); sbin/jool '4.1.12.0'; usr/share/license/firmware/jool-4.1.12.txt
- Note: Out-of-tree NAT64/SIIT module built into the kernel plus its userspace client.

### lrdmwl @ 11.171.0.24-P39-20190123  (third-party, kernel-module, confidence high)
- Files: `lib/modules/6.1.175/kernel/drivers/net/wireless/laird/lrdmwl/lrdmwl.ko`, `lib/modules/6.1.175/kernel/drivers/net/wireless/laird/lrdmwl/lrdmwl_sdio.ko`, `lib/firmware/lrdmwl/regpwr_60.db`
- Version basis: lrdmwl.ko modinfo 'version=11.171.0.24-P39-20190123', 'author=Laird Connectivity', 'description=Laird Connectivity 60 Series Wireless Network Driver'

### marvell-88w8997-firmware @ 5.5.58.5  (third-party, firmware-blob, confidence medium)
- Files: `lib/firmware/lrdmwl/88W8997_60_sdio_sdio_v5.5.58.5.bin`
- Version basis: file name '88W8997_60_sdio_sdio_v5.5.58.5.bin' (Laird 60 Series / Marvell 88W8997 SDIO Wi-Fi firmware, loaded by lrdmwl)

### ti-wl18xx-firmware @ 8.9.0.0.88  (third-party, firmware-blob, confidence high)
- Files: `lib/firmware/ti-connectivity/wl18xx-fw-4.bin`, `lib/firmware/LICENCE.ti-connectivity`
- Version basis: wl18xx-fw-4.bin 'Firmware Revision (FRev) Rev 8.9.0.0.88'

### ralink-rt2870-firmware @ not stated in image  (third-party, firmware-blob, confidence medium)
- Files: `lib/firmware/rt2870.bin`, `lib/firmware/LICENCE.ralink-firmware.txt`
- Version basis: lib/firmware/rt2870.bin with LICENCE.ralink-firmware.txt 'Copyright (c) 2007, Ralink Technology Corporation'; the blob states no version

### wl18xx-ti-utils @ 1.1  (third-party, executable, confidence medium)
- Files: `usr/sbin/wlconf`, `lib/firmware/ti-connectivity/wl18xx-conf.bin`, `lib/firmware/ti-connectivity/struct.bin`
- Version basis: usr/share/license/firmware/wl18xx-ti-utils-1.1.txt; usr/sbin/wlconf strings 'wl18xx-conf-default.bin', 'wl18xx-conf.bin'; no version string in the binary

### busybox @ 1.36.0  (third-party, executable, confidence high)
- Files: `bin/busybox`
- Version basis: bin/busybox 'BusyBox v1.36.0'; usr/share/license/firmware/busybox-1.36.0.txt

### glibc @ 2.35  (third-party, shared-library, confidence high)
- Files: `lib/libc.so.6`, `lib/ld-linux.so.3`, `lib/libm.so.6`, `lib/libresolv.so.2`, `lib/libcrypt.so.1`, `lib/libpthread.so.0`, `lib/libdl.so.2`, `lib/librt.so.1`, `lib/libnsl.so.1`, `lib/libnss_dns.so.2`, `lib/libutil.so.1`, `lib/libthread_db.so.1`
- Version basis: lib/libc.so.6 'GNU C Library (GNU libc) stable release version 2.35.'; usr/share/license/firmware/glibc-2.35.txt

### gcc @ 7.4.0  (third-party, shared-library, confidence high)
- Files: `lib/libgcc_s.so.1`, `lib/libstdc++.so.6.0.24`, `usr/lib/libatomic.so.1.2.0`
- Version basis: 'GCC: (GNU) 7.4.0' in libstdc++/libgcc_s/libatomic; libstdc++.so.6.0.24 matches GCC 7; usr/share/license/firmware/gcc-runtime-7.4.0.txt

### openssl @ 3.5.7  (third-party, shared-library, confidence high)
- Files: `usr/lib/libcrypto.so.3`, `usr/lib/libssl.so.3`, `usr/bin/openssl`, `etc/ssl/openssl.cnf`
- Version basis: 'OpenSSL 3.5.7 9 Jun 2026' in libcrypto.so.3 and usr/bin/openssl; usr/share/license/firmware/openssl-3.5.7.txt

### zlib @ 1.3.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libz.so.1.3.1`
- Version basis: 'deflate 1.3.1 Copyright 1995-2024' / 'inflate 1.3.1'; file name libz.so.1.3.1; usr/share/license/firmware/zlib-1.3.1.txt

### curl @ 8.20.0  (third-party, shared-library, confidence high)
- Files: `usr/bin/curl`, `usr/lib/libcurl.so.4.8.0`
- Version basis: 'curl 8.20.0 (arm-unknown-linux-gnu)' in usr/bin/curl, 'libcurl/8.20.0' in libcurl.so.4.8.0; usr/share/license/firmware/curl-8.20.0.txt

### openssh @ 10.3p1  (third-party, executable, confidence high)
- Files: `usr/sbin/sshd`, `usr/bin/ssh`, `usr/bin/scp`, `usr/libexec/sftp-server`, `usr/libexec/sshd-auth`, `usr/libexec/sshd-session`
- Version basis: 'OpenSSH_10.3p1' in sshd, ssh, sshd-auth, sshd-session; usr/share/license/firmware/openssh-10.3p1.txt

### bind @ 9.18.49  (third-party, shared-library, confidence high)
- Files: `usr/bin/dig`, `usr/bin/nsupdate`, `usr/lib/libbind9-9.18.49.so`, `usr/lib/libdns-9.18.49.so`, `usr/lib/libisc-9.18.49.so`, `usr/lib/libns-9.18.49.so`, `usr/lib/libisccfg-9.18.49.so`, `usr/lib/libirs-9.18.49.so`, `usr/lib/libisccc-9.18.49.so`
- Version basis: SONAMEs libdns-9.18.49.so, libisc-9.18.49.so etc. carry the full release; usr/share/license/firmware/bind-9.18.49.txt

### libuv @ 1.51.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libuv.so.1.0.0`
- Version basis: '1.51.0' next to uv_version_string in libuv.so.1.0.0; usr/share/license/firmware/libuv-1.51.0.txt

### chrony @ 4.6.1  (third-party, executable, confidence high)
- Files: `usr/sbin/chronyd`, `usr/sbin/chronyc`
- Version basis: '4.6.1' and 'chronyd (chrony) version %s' in chronyd; usr/share/license/firmware/chrony-4.6.1.txt

### libcap @ 2.69  (third-party, static, confidence medium)
- Files: `usr/sbin/chronyd`
- Version basis: statically linked into chronyd (cap_from_text()/cap_set_proc() messages and libcap's capability-name table 'cap_chown', 'cap_dac_override' ...; no libcap.so in DT_NEEDED or on disk); version only from usr/share/license/firmware/libcap-2.69.txt

### conntrack-tools @ 1.0.1  (third-party, executable, confidence high)
- Files: `usr/sbin/conntrack`
- Version basis: usr/sbin/conntrack '%s v%s (conntrack-tools)' with '1.0.1'; usr/share/license/firmware/conntrack-tools-1.0.1.txt

### libnetfilter_conntrack @ 1.0.1  (third-party, static, confidence medium)
- Files: `usr/sbin/conntrack`
- Version basis: nfct_* symbols in usr/sbin/conntrack, which has no shared libnetfilter_conntrack (static); version only from usr/share/license/firmware/libnetfilter_conntrack-1.0.1.txt

### libnfnetlink @ 1.0.1  (third-party, static, confidence medium)
- Files: `usr/sbin/conntrack`
- Version basis: nfnl_* symbols in usr/sbin/conntrack (static); version only from usr/share/license/firmware/libnfnetlink-1.0.1.txt

### cron @ 1.0  (third-party, executable, confidence medium)
- Files: `usr/sbin/crond`
- Version basis: usr/sbin/crond (Lineo/uClinux cron derived from Paul Vixie's; usr/share/license/firmware/cron-1.0.txt 'Copyright 2001, Lineo Inc.'); no version string in the binary

### isc-dhcp @ 4.1-ESV-R16-P2  (third-party, executable, confidence high)
- Files: `usr/sbin/dhcpd`, `usr/sbin/dhcrelay`
- Version basis: 'isc-dhcpd-%s' and '4.1-ESV-R16-P2' in dhcpd and dhcrelay; usr/share/license/firmware/dhcp-4.1-ESV-R16-P2.txt

### dhcpcd @ 7.2.5  (third-party, executable, confidence high)
- Files: `usr/sbin/dhcpcd`
- Version basis: 'dhcpcd-7.2.5 starting'; usr/share/license/firmware/dhcpcd-7.2.5.txt

### dnsmasq @ 2.90  (third-party, executable, confidence high)
- Files: `usr/sbin/dnsmasq`
- Version basis: 'dnsmasq-2.90' in usr/sbin/dnsmasq; usr/share/license/firmware/dnsmasq-2.90.txt

### e2fsprogs @ 1.45.7  (third-party, executable, confidence high)
- Files: `usr/bin/mke2fs`, `usr/bin/resize2fs`
- Version basis: '1.45.7' in mke2fs and resize2fs; usr/share/license/firmware/e2fsprogs-1.45.7.txt

### ebtables @ 2.0.10-4  (third-party, executable, confidence high)
- Files: `usr/sbin/ebtables`
- Version basis: 'ebtables v2.0.10-4 (December 20...' in usr/sbin/ebtables; usr/share/license/firmware/ebtables-v2.0.10-4.txt

### ethtool @ 6.5  (third-party, executable, confidence high)
- Files: `usr/sbin/ethtool`, `usr/share/bash-completion/completions/ethtool`
- Version basis: 'ethtool version 6.5'; usr/share/license/firmware/ethtool-6.5.txt

### google-authenticator-libpam @ 1.09  (third-party, executable, confidence high)
- Files: `usr/bin/google-authenticator`, `usr/lib/security/pam_google_authenticator.so`
- Version basis: 'google-authenticator 1.09' in usr/bin/google-authenticator; usr/share/license/firmware/google-authenticator-libpam-1.09.txt

### hostapd @ 2.11  (third-party, executable, confidence high)
- Files: `usr/sbin/hostapd`, `usr/sbin/hostapd_cli`
- Version basis: 'hostapd_cli v2.11' and '2.11' in hostapd; usr/share/license/firmware/hostapd-2.11.txt

### wpa_supplicant @ 2.11  (third-party, executable, confidence high)
- Files: `usr/sbin/wpa_supplicant`, `usr/sbin/wpa_cli`
- Version basis: 'wpa_supplicant v2.11', 'wpa_cli v2.11'; usr/share/license/firmware/wpa_supplicant-2.11.txt

### libnl @ 3.2.29  (third-party, static, confidence medium)
- Files: `usr/sbin/hostapd`, `usr/sbin/wpa_supplicant`, `usr/sbin/iw`, `sbin/jool`
- Version basis: libnl-3/genl symbols (nl_socket_alloc, nl_cache_mngt_register, nl_ctrl_search ...) inside hostapd, wpa_supplicant, iw and jool, none of which needs a shared libnl (none on disk); version only from usr/share/license/firmware/libnl-3.2.29.txt

### iproute2 @ 6.1.0  (third-party, executable, confidence high)
- Files: `sbin/ip`, `sbin/tc`, `sbin/bridge`
- Version basis: 'iproute2-%s' with '6.1.0' in sbin/ip and sbin/tc; usr/share/license/firmware/iproute2-6.1.0.txt

### iptables @ 1.8.8  (third-party, executable, confidence high)
- Files: `sbin/xtables-legacy-multi`, `sbin/iptables-apply`, `usr/lib/libxtables.so.12.6.0`, `usr/lib/libip4tc.so.2.0.0`, `usr/lib/libip6tc.so.2.0.0`
- Version basis: '1.8.8' with '%s v%s' in xtables-legacy-multi; usr/share/license/firmware/iptables-1.8.8.txt

### iw @ 5.19  (third-party, executable, confidence high)
- Files: `usr/sbin/iw`
- Version basis: 'iw version %s' with '5.19'; usr/share/license/firmware/iw-5.19.txt

### jq @ 1.8.2  (third-party, executable, confidence high)
- Files: `usr/bin/jq`
- Version basis: '1.8.2' in usr/bin/jq; usr/share/license/firmware/jq-1.8.2.txt

### oniguruma @ not stated in image  (third-party, static, confidence medium)
- Files: `usr/bin/jq`
- Version basis: onig_*/Onig* symbols and 'ONIG-MONITOR' in usr/bin/jq (bundled with jq, no shared libonig); no version string

### keepalived @ 2.3.2  (third-party, executable, confidence high)
- Files: `usr/sbin/keepalived`
- Version basis: 'Keepalived v2.3.2 (11/03,2024)'; usr/share/license/firmware/keepalived-2.3.2.txt

### l2tpd @ 0.69  (third-party, executable, confidence medium)
- Files: `usr/sbin/l2tpd`
- Version basis: usr/sbin/l2tpd 'l2tpd version 0.69'; the licence file is named usr/share/license/firmware/l2tpd-0.70.txt

### libestr @ 0.1.11  (third-party, shared-library, confidence high)
- Files: `usr/lib/libestr.so.0.0.0`
- Version basis: '0.1.11' in libestr.so.0.0.0; usr/share/license/firmware/libestr-0.1.11.txt

### libfastjson @ 0.99.8  (third-party, shared-library, confidence high)
- Files: `usr/lib/libfastjson.so.4.2.0`
- Version basis: fjson_version with '0.99.8'; usr/share/license/firmware/libfastjson-0.99.8.txt

### libpcap @ 1.9.1  (third-party, static, confidence high)
- Files: `usr/sbin/tcpdump`
- Version basis: 'libpcap version 1.9.1 (without TPACKET)' in usr/sbin/tcpdump (static); usr/share/license/firmware/libpcap-1.9.1.txt

### tcpdump @ 4.99.1  (third-party, executable, confidence high)
- Files: `usr/sbin/tcpdump`
- Version basis: '4.99.1' in usr/sbin/tcpdump; usr/share/license/firmware/tcpdump-4.99.1.txt

### libpwquality @ 1.4.5  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libpwquality.so.1.0.2`, `usr/lib/security/pam_pwquality.so`
- Version basis: pwquality_* in libpwquality.so.1.0.2; version only from usr/share/license/firmware/libpwquality-1.4.5.txt

### linux-pam @ 1.6.0  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libpam.so.0.85.1`, `usr/lib/libpamc.so.0.82.1`, `usr/lib/libpam_misc.so.0.82.1`, `sbin/unix_chkpwd`, `usr/sbin/faillock`, `usr/lib/security/pam_unix.so`, `usr/lib/security/pam_faillock.so`, `usr/lib/security/pam_env.so`, `usr/lib/security/pam_exec.so`, `usr/lib/security/pam_deny.so`, `usr/lib/security/pam_permit.so`, `usr/lib/security/pam_warn.so`, `usr/lib/security/pam_faildelay.so`
- Version basis: libpam.so.0.85.1 symbol versions up to LIBPAM_MODUTIL_1.4.1 (consistent); release only from usr/share/license/firmware/Linux-PAM-1.6.0.txt

### lzo @ 2.09  (third-party, static, confidence medium)
- Files: `usr/sbin/openvpnd`
- Version basis: usr/sbin/openvpnd build line 'OpenVPN 2.6.19 [SSL (OpenSSL)] [LZO] ...' and 'Cannot initialize LZO compression library (lzo_init() ...' with no liblzo2 in DT_NEEDED or on disk (static); version only from usr/share/license/firmware/lzo-2.09.txt

### openvpn @ 2.6.19  (third-party, executable, confidence high)
- Files: `usr/sbin/openvpnd`
- Version basis: 'OpenVPN 2.6.19 [SSL (OpenSSL)] [LZO] [EPOLL] [MH/PKTINFO] [AEAD]'; usr/share/license/firmware/openvpn-2.6.19.txt

### module-init-tools @ 3.1-pre5  (third-party, executable, confidence high)
- Files: `sbin/insmod`, `sbin/rmmod`
- Version basis: 'module-init-tools version 3.1-pre5' in insmod and rmmod; usr/share/license/firmware/module-init-tools-3.1-pre5.txt

### ndp-proxy @ 20170227  (third-party, executable, confidence medium)
- Files: `usr/sbin/ndp-proxy`
- Version basis: usr/sbin/ndp-proxy ('/var/run/ndp-proxy.pid'); version only from usr/share/license/firmware/ndp-proxy-20170227.txt

### net-snmp @ 5.9.5.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/libnetsnmp.so.45.0.0`, `usr/lib/libnetsnmpagent.so.45.0.0`, `usr/lib/libnetsnmpmibs.so.45.0.0`, `usr/lib/libnetsnmphelpers.so.45.0.0`, `usr/sbin/snmpd`, `usr/bin/snmpget`, `usr/bin/snmpset`, `usr/bin/net-snmptrap`
- Version basis: '5.9.5.2' in libnetsnmp.so.45.0.0; usr/share/license/firmware/net-snmp-5.9.5.2.txt

### oath-toolkit @ 2.6.7  (third-party, shared-library, confidence high)
- Files: `usr/lib/liboath.so.0.1.3`, `usr/bin/oathtool`, `usr/lib/security/pam_oath.so`
- Version basis: '2.6.7' in liboath.so.0.1.3 and oathtool ('OATH Toolkit %s/%s'); usr/share/license/firmware/oath-toolkit-2.6.7.txt

### odhcp6c @ 2016.02  (third-party, executable, confidence medium)
- Files: `usr/sbin/odhcp6c`
- Version basis: usr/sbin/odhcp6c usage text; version only from usr/share/license/firmware/odhcp6c-2016.02.txt

### opendoas @ 6.8.1  (third-party, executable, confidence medium)
- Files: `usr/bin/doas`, `etc/doas.conf`
- Version basis: usr/bin/doas ('doas [-Lns] [-C config]'); version only from usr/share/license/firmware/opendoas-6.8.1.txt

### pam_radius @ 20181211  (third-party, shared-library, confidence medium)
- Files: `usr/lib/security/pam_radius_auth.so`
- Version basis: pam_radius_auth.so; version only from usr/share/license/firmware/pam_radius-20181211.txt

### pam_script @ 1.1.8  (third-party, shared-library, confidence medium)
- Files: `usr/lib/security/pam_script.so`
- Version basis: pam_script.so; version only from usr/share/license/firmware/pam_script-1.1.8.txt

### pam_tacplus @ 1.6.1  (third-party, shared-library, confidence medium)
- Files: `usr/lib/security/pam_tacplus.so`, `usr/lib/libtac.so.3.1.0`
- Version basis: pam_tacplus.so and libtac.so.3.1.0 (tac_* functions); version only from usr/share/license/firmware/pam_tacplus-1.6.1.txt

### ppp @ 2.4.9  (third-party, executable, confidence high)
- Files: `usr/sbin/pppd`, `usr/sbin/chat`, `usr/lib/pppd/2.4.9/pppoe.so`
- Version basis: 'pppd version %s' with '2.4.9' in pppd; plugin dir usr/lib/pppd/2.4.9; usr/share/license/firmware/ppp-2.4.9.txt

### pptp-linux @ 1.8.0  (third-party, executable, confidence high)
- Files: `usr/sbin/pptp`
- Version basis: 'pptp version 1.8.0'; usr/share/license/firmware/pptp-1.8.0.txt

### pptpd @ 1.4.0  (third-party, executable, confidence high)
- Files: `usr/sbin/pptpd`, `usr/sbin/pptpctrl`
- Version basis: '1.4.0' in usr/sbin/pptpd; usr/share/license/firmware/pptpd-1.4.0.txt

### pure-ftpd @ 1.0.52  (third-party, executable, confidence high)
- Files: `usr/sbin/ftpd`
- Version basis: usr/sbin/ftpd 'Pure-FTPd - http://pureftpd.org/' and '1.0.52'; usr/share/license/firmware/pure-ftpd-1.0.52.txt

### libqrencode @ 4.1.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libqrencode.so.4.1.1`
- Version basis: '4.1.1' in libqrencode.so.4.1.1; usr/share/license/firmware/qrencode-4.1.1.txt

### radvd @ 2.11  (third-party, executable, confidence high)
- Files: `usr/sbin/radvd`
- Version basis: '2.11' in usr/sbin/radvd; usr/share/license/firmware/radvd-2.11.txt

### rsyslog @ 8.2312.0  (third-party, executable, confidence high)
- Files: `usr/sbin/rsyslogd`, `usr/lib/rsyslog/imklog.so`, `usr/lib/rsyslog/imudp.so`, `usr/lib/rsyslog/imuxsock.so`, `usr/lib/rsyslog/lmnsd_ossl.so`, `usr/lib/rsyslog/lmnet.so`
- Version basis: 'rsyslogd  8.2312.0 (aka %4d.%' in rsyslogd; usr/share/license/firmware/rsyslog-8.2312.0-Apache.txt

### shadow @ 4.15.1  (third-party, executable, confidence medium)
- Files: `usr/bin/passwd`, `usr/sbin/chpasswd`
- Version basis: shadow_progname/shadow_logfd in passwd (shadow-utils); version only from usr/share/license/firmware/shadow-4.15.1.txt

### sipcalc @ 1.1.6  (third-party, executable, confidence high)
- Files: `usr/bin/sipcalc`
- Version basis: '1.1.6' in usr/bin/sipcalc; usr/share/license/firmware/sipcalc-1.1.6.txt

### strongswan @ 6.0.2  (third-party, shared-library, confidence high)
- Files: `usr/libexec/ipsec/charon`, `usr/libexec/ipsec/swanctl`, `usr/libexec/ipsec/xfrmi`, `usr/libexec/ipsec/swanctld`, `usr/lib/ipsec/libcharon.so.0.0.0`, `usr/lib/ipsec/libstrongswan.so.0.0.0`, `usr/lib/ipsec/libvici.so.0.0.0`, `etc/strongswan.conf`
- Version basis: 'strongSwan 6.0.2' in charon; usr/share/license/firmware/strongswan-6.0.2.txt

### totd @ 1.5.3  (third-party, executable, confidence high)
- Files: `usr/sbin/totd`, `etc/totd_dns.conf`
- Version basis: '1.5.3' in usr/sbin/totd; usr/share/license/firmware/totd-1.5.3.txt

### wireguard-tools @ 1.0.20210424  (third-party, executable, confidence high)
- Files: `usr/bin/wg`, `usr/share/www/wireguard.js`
- Version basis: 'wireguard-tools v%s' with '1.0.20210424' in usr/bin/wg; usr/share/www/wireguard.js is wireguard-tools' keygen-html ('Copyright (C) 2015-2020 Jason A. Donenfeld'); usr/share/license/firmware/wireguard-tools-1.0.20210424.txt

### xinetd @ 2.3.15.4  (third-party, executable, confidence high)
- Files: `usr/sbin/xinetd`
- Version basis: '2.3.15.4' in usr/sbin/xinetd; usr/share/license/firmware/xinetd-2.3.15.4.txt

### lldpd @ 1.0.20  (third-party, executable, confidence high)
- Files: `usr/sbin/lldpd`, `usr/sbin/lldpcli`, `usr/lib/liblldpctl.so.4.10.0`
- Version basis: 'lldpd 1.0.20 starting...' in usr/sbin/lldpd (no licence file names it)

### libevent @ 2.1.12  (third-party, static, confidence high)
- Files: `usr/sbin/lldpd`
- Version basis: '2.1.12-stable' and libevent's own messages ('Added a signal to event base %p ...') in usr/sbin/lldpd, no shared libevent (bundled by lldpd)

### ca-certificates @ 20260514  (third-party, data, confidence medium)
- Files: `etc/ssl/certs/ca-certificates.crt`
- Version basis: etc/ssl/certs/ca-certificates.crt; version only from usr/share/license/firmware/ca-certificates-20260514.txt

### xbus @ 1.0  (third-party, executable, confidence medium)
- Files: `usr/sbin/xbusd`
- Version basis: usr/sbin/xbusd ('xbus.socket'); usr/share/license/firmware/xbus-1.0.txt (BSD-3-Clause, 'Copyright (c) 2016-2021 Tomas Paukrt'); no version string in the binary
- Note: Small message-bus daemon published as a separately licensed BSD project by an Advantech developer; listed as third-party because the image ships its own licence file.
