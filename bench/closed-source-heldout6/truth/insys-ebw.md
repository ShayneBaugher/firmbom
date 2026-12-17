# Ground truth: insys-ebw

- Product: INSYS icom (MoRoS) EBW industrial router/gateway, INSYS OS update 2.12.22 (Monitoring 2.6.3)
- Layout: Update_EBW_2.12.22_Monitoring_2.6.3.zip (plain zip, 6 members): system_EBW_2.12.22 and system_EBW_L_2.12.22 are legacy uImage files (gzip kernel at 0x40, ARM AT91; Linux 3.4.108 and 2.6.39.4) each carrying an LZMA/xz-compressed newc cpio initramfs root (root_ebw: 430 files, root_ebwL: 427 files) found by carving the decompressed kernel; data_EBW_2.12.22 is a uImage-wrapped squashfs 4 (LZMA/xz, 51 files, installed under /cramfs by install_cramfs); Monitoring_2.6.3 is a uImage with an OpenSSL 'Salted__' encrypted payload (not assessed); two PDF manuals. Paths are relative to x/: zip/ (zip members), root_ebw/ and root_ebwL/ (initramfs roots), data/ (squashfs at offset 0x40 of data_EBW_2.12.22).

Summary: 40 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### linux-kernel @ 3.4.108  (third-party, kernel, confidence high)
- Files: `zip/system_EBW_2.12.22#0x40`, `root_ebw/lib/modules/mtdswap.ko`, `root_ebw/lib/modules/ath.ko`, `root_ebw/lib/modules/ath6kl_sdio.ko`, `root_ebw/lib/modules/cfg80211.ko`
- Version basis: 'Linux version 3.4.108 (user@morossdk) (gcc version 4.0.0 (DENX ELDK 4.1 4.0.0)) #323 Mon Dec 19 10:01:53 CET 2022' in the gzip uImage of system_EBW_2.12.22 (ARM, AT91 SoC); module vermagic=3.4.108 in lib/modules/*.ko
- Note: The EBW_L (LTE) variant kernel system_EBW_L_2.12.22 states 'Linux version 2.6.39.4 ... #439 PREEMPT Mon Dec 19 10:02:27 CET 2022' (zip/system_EBW_L_2.12.22#0x40). The initramfs root file systems of both kernels are LZMA/xz cpio archives inside the decompressed kernel.

### busybox @ 1.31.1  (third-party, executable, confidence high)
- Files: `root_ebw/bin/busybox`, `root_ebwL/bin/busybox`
- Version basis: 'BusyBox v1.31.1 (2020-01-29 08:21:22 CET)' banner; udhcp 1.31.1

### glibc @ 2.3.5  (third-party, shared-library, confidence high)
- Files: `root_ebw/lib/libc-2.3.5.so`, `root_ebwL/lib/libc-2.3.5.so`, `root_ebw/lib/ld-2.3.5.so`, `root_ebw/lib/libcrypt-2.3.5.so`, `root_ebw/lib/libdl-2.3.5.so`, `root_ebw/lib/libnsl-2.3.5.so`, `root_ebw/lib/libnss_dns-2.3.5.so`, `root_ebw/lib/libnss_files-2.3.5.so`, `root_ebw/lib/libresolv-2.3.5.so`, `root_ebw/lib/librt-2.3.5.so`, `root_ebw/lib/libutil-2.3.5.so`
- Version basis: 'GNU C Library stable release version 2.3.5, by Roland McGrath et al.' in libc-2.3.5.so; file names carry 2.3.5

### linuxthreads @ 0.10  (third-party, shared-library, confidence medium)
- Files: `root_ebw/lib/libpthread-0.10.so`
- Version basis: file name libpthread-0.10.so (glibc 2.3.5 LinuxThreads add-on, version 0.10 is the add-on's own number)

### zlib @ 1.2.2.2  (third-party, shared-library, confidence high)
- Files: `root_ebw/lib/libz.so.1.2.2.2`, `root_ebwL/lib/libz.so.1.2.2.2`
- Version basis: 'deflate 1.2.2.2 Copyright 1995-2004 Jean-loup Gailly' and 'inflate 1.2.2.2 Copyright 1995-2004 Mark Adler'

### openssl @ 1.1.1q  (third-party, shared-library, confidence high)
- Files: `data/libcrypto.so.1.1`, `data/libssl.so.1.1`, `data/openssl`
- Version basis: 'OpenSSL 1.1.1q  5 Jul 2022' in libcrypto.so.1.1 and libssl.so.1.1; openssl command-line tool links them

### openvpn @ 2.4.12  (third-party, executable, confidence high)
- Files: `data/openvpn`
- Version basis: 'OpenVPN 2.4.12 arm-unknown-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [MH/PKTINFO] [AEAD] built on Nov  3 2022'

### lzo @ not stated in image  (third-party, static, confidence medium)
- Files: `data/openvpn`
- Version basis: openvpn banner '[LZO]' plus 'LZO compression initializing' / 'Cannot initialize LZO compression library' strings; liblzo2 statically linked, release not stated

### lz4 @ not stated in image  (third-party, static, confidence medium)
- Files: `data/openvpn`
- Version basis: openvpn banner '[LZ4]', 'LZ4 compression initializing' and comp-lz4.c; LZ4 code linked in, release not stated

### openswan @ 2.6.52.3  (third-party, executable, confidence high)
- Files: `data/pluto`, `data/whack`
- Version basis: 'Linux Openswan 2.6.52.3' in whack; source paths /home/user/eldk/arm/usr/src/Openswan-2.6.52.3/programs/pluto/*.c in pluto

### dropbear @ 2022.82  (third-party, executable, confidence high)
- Files: `data/dropbearmulti`
- Version basis: 'SSH-2.0-dropbear_2022.82' and version string '2022.82' in dropbearmulti

### dnsmasq @ 2.80  (third-party, executable, confidence high)
- Files: `data/dnsmasq`
- Version basis: 'dnsmasq-2.80' and 'Dnsmasq version %s' in the binary

### hostapd @ 2.7-devel  (third-party, executable, confidence high)
- Files: `data/hostapd`, `data/hostapd_cli`
- Version basis: 'hostapd v2.7-devel' in hostapd

### wpa_supplicant @ 2.7-devel  (third-party, executable, confidence high)
- Files: `data/wpa_supplicant`
- Version basis: 'wpa_supplicant v2.7-devel' in the binary

### net-snmp @ 5.8  (third-party, shared-library, confidence high)
- Files: `data/libnetsnmp.so.35.0.0`, `data/libnetsnmpagent.so.35.0.0`, `data/libnetsnmphelpers.so.35.0.0`, `data/libnetsnmpmibs.so.35.0.0`, `data/snmpd`, `data/snmptrap`
- Version basis: build paths /home/user/eldk/arm/usr/src/net-snmp-5.8/build/... in libnetsnmp and snmpd; configure line in libnetsnmpmibs; soname .so.35 matches 5.8

### stunnel @ 5.67  (third-party, executable, confidence high)
- Files: `data/stunnel`
- Version basis: 'stunnel 5.67 on arm-unknown-linux-gnu platform' and source path stunnel-5.67

### tinyproxy @ 1.6.3  (third-party, executable, confidence high)
- Files: `data/tinyproxy`
- Version basis: 'Proxy-agent: tinyproxy/1.6.3' header string

### thttpd @ 2.26.2  (third-party, executable, confidence high)
- Files: `root_ebw/usr/bin/thttpd`, `root_ebwL/usr/bin/thttpd`
- Version basis: 'thttpd/2.26.2 April 4, 2012' version string

### ppp @ 2.4.5  (third-party, executable, confidence high)
- Files: `data/pppd`, `data/chat`, `root_ebw/lib/rp-pppoe.so`
- Version basis: '/usr/local/lib/pppd/2.4.5' plugin directory string in pppd; chat and the rp-pppoe plugin are shipped with the same ppp release

### pptp-client @ 1.10.0  (third-party, executable, confidence high)
- Files: `data/pptp`
- Version basis: 'pptp version 1.10.0' in pptp

### poptop @ 1.4.0  (third-party, executable, confidence high)
- Files: `data/pptpd`, `data/pptpctrl`, `data/bcrelay`
- Version basis: 'pptpd v%s' with version string '1.4.0' in pptpd; pptpctrl and bcrelay are the same PoPToP package

### radvd @ 1.8.5  (third-party, executable, confidence high)
- Files: `data/radvd`, `data/radvdump`
- Version basis: 'Version: %s' with the string '1.8.5' next to the radvd copyright (Pekka Savola) in radvd

### mgetty @ 1.1.34  (third-party, executable, confidence high)
- Files: `data/mgetty`
- Version basis: 'interim release 1.1.34-Nov30' in the mgetty binary

### ez-ipupdate @ 3.0.11b8  (third-party, executable, confidence high)
- Files: `data/ez-ipupdate`
- Version basis: '3.0.11b8' printed by 'ez-ipupdate Version %s' and $Id: ez-ipupdate.c,v 1.48 2001/07/17

### email @ not stated in image  (third-party, executable, confidence medium)
- Files: `data/email`
- Version basis: 'email - By Dean Jones; Version %s' banner, release string not stored in the binary

### iptables @ 1.4.10  (third-party, executable, confidence high)
- Files: `data/iptables-multi`, `data/ip6tables-multi`
- Version basis: '1.4.10' version string in iptables-multi and ip6tables-multi; libxtables.so.5 referenced

### tcpdump @ not stated in image  (third-party, executable, confidence high)
- Files: `data/tcpdump`
- Version basis: tcpdump program strings ('tcpdump: Couldn't find user'); release number not stored

### libpcap @ 1.1.1  (third-party, static, confidence high)
- Files: `data/tcpdump`
- Version basis: 'libpcap version 1.1.1' in tcpdump (statically linked)

### dhcp6 @ not stated in image  (third-party, executable, confidence medium)
- Files: `data/dhcp6c`
- Version basis: WIDE-DHCPv6 client (usage string 'dhcp6c [-c configfile] [-dDfi] [-p pid-file] interface', /var/db/dhcp6c_duid, dhcp6cctlkey); release not stated

### iproute2 @ not stated in image  (third-party, executable, confidence high)
- Files: `root_ebw/sbin/tc`, `root_ebwL/sbin/tc`, `root_ebw/usr/bin/tc`
- Version basis: 'tc utility, iproute2-ss%s' string; snapshot id not stored

### linux-pam @ not stated in image  (third-party, shared-library, confidence high)
- Files: `data/libpam.so.0`, `data/libpam_misc.so.0`, `data/security/libpam.so.0`, `data/security/libpam_misc.so.0`, `data/security/pam_exec.so`, `data/security/pam_listfile.so`, `data/security/pam_permit.so`
- Version basis: LIBPAM_1.0 / LIBPAM_EXTENSION_1.1.1 / LIBPAM_MODUTIL_1.1.3 symbol versions; libpam.so.0 major only, release not stated

### pam_radius @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `data/security/pam_radius_auth.so`
- Version basis: pam_radius_auth module name and strings; release not stated

### libmnl @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `root_ebw/lib/libmnl.so.0.1.0`
- Version basis: file name libmnl.so.0.1.0 and soname libmnl.so.0 (0.1.0 is a libtool interface version, not a release)

### libmodbus @ not stated in image  (third-party, shared-library, confidence high)
- Files: `root_ebw/lib/libmodbus.so.5.1.0`
- Version basis: exports libmodbus_version_major/minor/micro; soname libmodbus.so.5 (5.1.0 is an interface version, not a release)

### u-boot-tools @ not stated in image  (third-party, executable, confidence high)
- Files: `root_ebw/usr/bin/mkimage`, `root_ebw/usr/bin/fw_printenv`
- Version basis: mkimage prints U-Boot image usage ('Usage: %s -l image'); fw_printenv/fw_setenv environment tool ('/etc/fw_env.config'); release not stated

### mtd-utils @ not stated in image  (third-party, executable, confidence high)
- Files: `root_ebw/usr/bin/flashcp`
- Version basis: flashcp usage text ('Flash device to write to (e.g. /dev/mtd0, /dev/mtd1, etc.)'); release not stated

### qca-ath6kl-driver @ 3.4.0.237  (third-party, kernel-module, confidence high)
- Files: `root_ebw/lib/modules/ath.ko`, `root_ebw/lib/modules/ath6kl_sdio.ko`, `root_ebw/lib/modules/cfg80211.ko`
- Version basis: source paths ar6003-le-3-4-0_qca_oem.git/AR6003.LE/3.4.0-CS_Patch6-3.4.0.237/LinuxReleaseAth6kl/.../compat-wireless in the three modules (Qualcomm Atheros AR6003 ath6kl SDK with bundled compat-wireless cfg80211)

### qca-ath6kl-firmware @ 3.4.0.236  (third-party, firmware-blob, confidence high)
- Files: `data/fw-4.bin`, `data/bdata.bin`
- Version basis: fw-4.bin header 'QCA-ATH6KL' then '3.4.0.236.TABLET_DONGLE'; bdata.bin is the matching AR6003 board data (version not stated)

### tzdata @ not stated in image  (third-party, data, confidence medium)
- Files: `root_ebw/usr/share/zoneinfo/UTC`, `root_ebw/usr/share/zoneinfo/Europe/Berlin`, `root_ebw/usr/share/zoneinfo/Europe/London`
- Version basis: binary tz database (TZif) files under usr/share/zoneinfo; release not stated

### usb.ids @ not stated in image  (third-party, data, confidence medium)
- Files: `root_ebw/usr/share/usb.ids`
- Version basis: reduced usb.ids vendor/device list (Cinterion entries) used by the lsusb script; version not stated

### insys-os @ 2.12.22  (vendor, program, confidence high)
- Files: `root_ebw/lib/libmoros.so`, `root_ebw/lib/morosSNMP.so`, `root_ebw/lib/libmcip.so.1.0`, `root_ebw/lib/libipt.so`, `root_ebw/lib/libnss_uto.so.2`, `root_ebw/usr/bin/daemon_start`, `root_ebw/usr/bin/mcip`, `root_ebw/usr/bin/sdsl`, `root_ebw/usr/bin/chrootshell`, `root_ebw/usr/bin/ipt`, `root_ebw/usr/bin/startup_moros`, `root_ebw/usr/bin/start_dial`, `root_ebw/usr/bin/ip-up`, `root_ebw/usr/bin/ip-down`, `root_ebw/usr/bin/whats_inside`, `root_ebw/var/web/d`, `root_ebw/var/web/e`, `root_ebw/var/web/f`, `root_ebw/var/web/style7.css`, `root_ebw/var/web/INSYS-ROUTER-MIB.txt.bz2`, `root_ebw/var/web/help/help.tar.bz2`, `root_ebw/usr/share/connectivity_ca.crt`, `root_ebw/usr/share/apn.txt`, `root_ebw/usr/share/ip_default`, `root_ebw/etc/serge.conf`, `data/pamck`, `data/security/pam_fshadow.so`, `data/install_cramfs`, `data/deinstall_cramfs`, `data/data.md5`, `data/image-id`, `root_ebwL/lib/libmoros.so`, `root_ebwL/usr/bin/daemon_start`, `zip/english_EBW_Update_2.12.22_Monitoring_2.6.3.pdf`
- Version basis: usr/share/image-id and data/image-id carry the release; zip name Update_EBW_2.12.22_Monitoring_2.6.3; INSYS OS (MoRoS) programs, libmoros.so, web CGI (var/web/d,e,f), startup scripts
