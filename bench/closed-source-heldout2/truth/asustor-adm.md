# Ground truth: asustor-adm

- Product: ASUSTOR ADM 5.1.5.RNU1 for ARM64 (AS11xxTv2/AS12xxTv2/AS33xxTv2, e.g. AS3302T; Realtek SoC), Linux 5.10.107
- Layout: ARM64RT2_5.1.5.RNU1.img = /bin/sh header (378 bytes, ends 'exit 0;') + plain tar: Image (uncompressed arm64 kernel, Linux 5.10.107), initramfs (xz cpio, 817 files: busybox, glibc, core ADM daemons, lighttpd, openssh, e2fsprogs, mdadm), builtin.tgz (gzip tar, 5179 files under usr/builtin: samba, nginx, ffmpeg, ImageMagick, netatalk, cups, web UI ...), 5 board .dtb files, md5sum/cksum files. Paths below are 'initramfs!/<path in cpio>', 'builtin.tgz!/<path in tar>' and 'Image'.

Summary: 220 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

Notes: many versions come from build paths compiled into the binaries (/asustor/branch5_1_2026_12_02/arm64rt2/source/<package>-<version>/...). Left out on purpose: Paragon UFSD/NTFS/HFS+ (ufsd.ko, jnl.ko, mkntfs/chkntfs/mkhfs/chkhfs: commercial, not open source), Realtek RTD16xx multimedia/OMX/ION/VPU libraries (libOMX.realtek.*, libRTK_lib.so, libvpu.so, libjpu.so, librtk_ion.so: Realtek BSP binaries) and the AOSP-derived libcutils/libutils/libsync/libion shipped with them (no version, origin only inferred from names); in-kernel modules (wireguard.ko, exfat.ko, cifs.ko ...) are part of linux.

### asustor-adm @ 5.1.5.RNU1  (vendor, image, confidence high)
- Files: `initramfs!/etc/default/nas.conf`, `initramfs!/usr/sbin/nasmand`, `initramfs!/usr/sbin/stormand`, `initramfs!/usr/sbin/volmand`, `initramfs!/usr/sbin/raidmand`, `initramfs!/usr/sbin/netmand`, `initramfs!/usr/sbin/sysmond`, `initramfs!/usr/sbin/hostmand`, `initramfs!/usr/sbin/watchmand`, `initramfs!/usr/sbin/fwupdate`, `initramfs!/usr/bin/confutil`, `initramfs!/usr/bin/serviceutil` (+37 more)
- Version basis: etc/default/nas.conf 'Version = 5.1.5.RNU1' / 'Baseversion = 5.1.5.RNU1'; image header 'version=5.1.5.RNU1'; vendor daemons and libraries (nasmand, stormand, libnasman, libgeneral, apkg, appcentral, webman); build paths /asustor/branch5_1_2026_12_02/arm64rt2/

### linux @ 5.10.107  (third-party, image, confidence high)
- Files: `Image`, `initramfs!/lib/modules/5.10.107`, `builtin.tgz!/usr/builtin/lib/modules`
- Version basis: 'Linux version 5.10.107 (root@sw1-dailybuild) (aarch64-asustor_arm64_2024.04.26-linux-gnu-gcc (crosstool-NG 1.26.0) 13.2.0, GNU ld (crosstool-NG 1.26.0) 2.40) #1 SMP PREEMPT Wed Dec 2 03:51:23 CST 2026' in Image (uncompressed arm64 kernel); modules vermagic '5.10.107 SMP preempt mod_unload aarch64'

### busybox @ 1.36.1  (third-party, program, confidence high)
- Files: `initramfs!/bin/busybox`
- Version basis: 'BusyBox v1.36.1 (2026-12-02 05:25:58 CST)' in bin/busybox

### glibc @ 2.39  (third-party, shared-lib, confidence high)
- Files: `initramfs!/lib/libc.so.6`, `initramfs!/lib/ld-linux-aarch64.so.1`, `initramfs!/lib/libm.so.6`, `initramfs!/lib/libpthread.so.0`, `initramfs!/lib/libresolv.so.2`, `initramfs!/sbin/ldconfig`
- Version basis: 'GNU C Library (crosstool-NG 1.26.0) stable release version 2.39.' in lib/libc.so.6

### gcc @ 13.2.0  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/lib/libstdc++.so.6.0.32`, `initramfs!/lib/libgcc_s.so.1`, `initramfs!/lib/libatomic.so.1.2.0`, `initramfs!/lib/libitm.so.1.0.0`
- Version basis: 'GCC: (crosstool-NG 1.26.0) 13.2.0' comment in libstdc++.so.6.0.32 / libgcc_s.so.1 (runtime libraries of the toolchain)

### openssl @ 3.5.8  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libcrypto.so.3`, `initramfs!/usr/lib/libssl.so.3`, `initramfs!/usr/lib/engines-3/afalg.so`, `builtin.tgz!/usr/builtin/bin/openssl`, `builtin.tgz!/usr/builtin/lib/ossl-modules/legacy.so`
- Version basis: 'OpenSSL 3.5.8 25 Aug 2026' in usr/lib/libcrypto.so.3 and bin/openssl; build path source/openssl-3.5.8/

### openssl @ 1.1.1w  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/var/pppd/libcrypto.so.1.1`, `builtin.tgz!/usr/builtin/var/pppd/libssl.so.1.1`
- Version basis: 'OpenSSL 1.1.1w  11 Sep 2023' in var/pppd/libcrypto.so.1.1 (old library set kept beside a separate pppd)

### gnutls @ 3.8.5  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libgnutls.so.30.39.0`
- Version basis: 'Enabled GnuTLS 3.8.5 logging...' and '3.8.5' in libgnutls.so.30.39.0; build path source/gnutls-3.8.5/

### nettle @ 3.9.1  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libnettle.so.8.8`, `builtin.tgz!/usr/builtin/lib/libhogweed.so.6.8`
- Version basis: build path source/nettle-3.9.1/ in libnettle.so.8.8

### gmp @ 6.3.0  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libgmp.so.10.5.0`
- Version basis: '6.3.0' and build path source/gmp-6.3.0/ in libgmp.so.10.5.0

### libgcrypt @ 1.8.11  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libgcrypt.so.20.2.12`
- Version basis: '1.8.11' and build path source/libgcrypt-1.8.11/ in libgcrypt.so.20.2.12

### libgpg-error @ 1.48  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libgpg-error.so.0.35.0`
- Version basis: 'This is Libgpg-error 1.48-unknown - A runtime library'; build path source/libgpg-error-1.48/

### nss @ 3.99  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libnss3.so`, `builtin.tgz!/usr/builtin/lib/libnssutil3.so`, `builtin.tgz!/usr/builtin/lib/libsmime3.so`, `builtin.tgz!/usr/builtin/lib/libssl3.so`, `builtin.tgz!/usr/builtin/lib/libsoftokn3.so`, `builtin.tgz!/usr/builtin/lib/libfreebl3.so`
- Version basis: 'Version: NSS 3.99' in libnss3.so

### nspr @ 4.35  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libnspr4.so`, `builtin.tgz!/usr/builtin/lib/libplc4.so`, `builtin.tgz!/usr/builtin/lib/libplds4.so`
- Version basis: build path source/nspr-4.35/ in libnspr4.so

### krb5 @ 1.21.2  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libkrb5.so.3.3`, `builtin.tgz!/usr/builtin/lib/libgssapi_krb5.so.2.2`, `builtin.tgz!/usr/builtin/lib/libk5crypto.so.3.1`, `builtin.tgz!/usr/builtin/lib/libkrb5support.so.0.1`
- Version basis: build path source/krb5-1.21.2/ in libkrb5.so.3.3

### cryptsetup @ 2.7.2  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/cryptsetup`, `builtin.tgz!/usr/builtin/lib/libcryptsetup.so.12.10.0`
- Version basis: '2.7.2' and build path source/cryptsetup-2.7.2/ in libcryptsetup.so.12.10.0

### keyutils @ 1.6.3  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libkeyutils.so.1.10`
- Version basis: 'keyutils-1.6.3' in libkeyutils.so.1.10

### libxcrypt @ 4.4.36  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libcrypt.so.1.1.0`
- Version basis: build path source/libxcrypt-4.4.36/ in usr/lib/libcrypt.so.1.1.0

### putty @ 0.80  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/puttygen`
- Version basis: build path source/putty-0.80/cmdgen.c in bin/puttygen

### zlib @ 1.3.1  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libz.so.1.3.1`, `builtin.tgz!/usr/builtin/libexec/sudo/libsudo_z.so.0.0.0`
- Version basis: ' deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler ' in usr/lib/libz.so.1.3.1 (also in sudo's libsudo_z.so)

### zlib @ 1.2.8  (third-party, static-embedded, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/rsync`
- Version basis: ' deflate 1.2.8 Copyright 1995-2013 Jean-loup Gailly and Mark Adler ' and ' inflate 1.2.8 ' compiled into bin/rsync (rsync's bundled zlib)

### zlib @ 1.2.13  (third-party, static-embedded, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/mariadb/libmariadb.so.3`
- Version basis: ' deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly and Mark Adler ' compiled into lib/mariadb/libmariadb.so.3

### bzip2 @ 1.0.8  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libbz2.so.1.0.8`
- Version basis: '1.0.8, 13-Jul-2019' in usr/lib/libbz2.so.1.0.8

### xz @ 5.4.6  (third-party, shared-lib, confidence high)
- Files: `initramfs!/bin/xz`, `initramfs!/lib/liblzma.so.5.4.6`
- Version basis: 'xz (XZ Utils) 5.4.6' in bin/xz; lib/liblzma.so.5.4.6

### lz4 @ 1.9.4  (third-party, shared-lib, confidence high)
- Files: `initramfs!/bin/lz4`, `builtin.tgz!/usr/builtin/lib/liblz4.so.1.9.4`
- Version basis: 'LZ4 command line interface' and '1.9.4' in bin/lz4; lib/liblz4.so.1.9.4

### zstd @ 1.5.6  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/zstd`, `builtin.tgz!/usr/builtin/lib/libzstd.so.1.5.6`
- Version basis: 'v1.5.6' in bin/zstd; lib/libzstd.so.1.5.6

### xxhash @ 0.8.2  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/xxhsum`, `builtin.tgz!/usr/builtin/lib/libxxhash.so.0.8.2`
- Version basis: '0.8.2' in bin/xxhsum; lib/libxxhash.so.0.8.2

### brotli @ 1.1.0  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/brotli`, `builtin.tgz!/usr/builtin/lib/libbrotlicommon.so.1.1.0`, `builtin.tgz!/usr/builtin/lib/libbrotlidec.so.1.1.0`, `builtin.tgz!/usr/builtin/lib/libbrotlienc.so.1.1.0`
- Version basis: build path objs/brotli-1.1.0 in bin/brotli and libbrotlienc.so.1.1.0

### lzo @ 2.10  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/liblzo2.so.2.0.0`
- Version basis: '-2.10' version fragment in usr/lib/liblzo2.so.2.0.0 (single weak string)

### libarchive @ 3.8.7  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libarchive.so.13.8.7`
- Version basis: 'libarchive 3.8.7' in usr/lib/libarchive.so.13.8.7

### p7zip @ 16.02  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/p7zip/7z`, `builtin.tgz!/usr/builtin/lib/p7zip/7za`, `builtin.tgz!/usr/builtin/lib/p7zip/7zr`, `builtin.tgz!/usr/builtin/lib/p7zip/7z.so`, `builtin.tgz!/usr/builtin/lib/p7zip/Codecs/Rar.so`
- Version basis: '7-Zip (a) [64] 16.02 : Copyright (c) 1999-2016 Igor Pavlov : 2016-05-21' in lib/p7zip/7za

### zip @ not stated in image  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/bin/zip`
- Version basis: not stated in image: Info-ZIP zip ('modified for Zip 3', 'Set ZIP64_SUPPORT in Zip 3'); release string not found

### tar @ 1.35  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/toolkit/tar`
- Version basis: build path source/tar-1.35/ in toolkit/tar

### openssh @ 10.6p1  (third-party, program, confidence high)
- Files: `initramfs!/usr/sbin/sshd`, `initramfs!/usr/bin/sshd-session`, `initramfs!/usr/bin/sshd-auth`, `initramfs!/usr/bin/scp`, `initramfs!/usr/bin/sftp-server`, `initramfs!/usr/bin/ssh-keygen`, `builtin.tgz!/usr/builtin/bin/ssh`, `builtin.tgz!/usr/builtin/bin/sftp`, `builtin.tgz!/usr/builtin/bin/ssh-agent`, `builtin.tgz!/usr/builtin/bin/ssh-add`, `builtin.tgz!/usr/builtin/bin/ssh-keyscan`
- Version basis: 'OpenSSH_10.6p1' in usr/sbin/sshd, bin/ssh; build path source/openssh-10.6p1/

### lighttpd @ 1.4.76  (third-party, program, confidence high)
- Files: `initramfs!/usr/sbin/lighttpd`, `initramfs!/usr/sbin/lighttpd-angel`, `initramfs!/usr/lib/lighttpd/mod_openssl.so`, `initramfs!/usr/lib/lighttpd/mod_webdav.so`
- Version basis: 'lighttpd/1.4.76 (ssl) - a light and fast webserver' in usr/sbin/lighttpd; build path source/lighttpd-1.4.76/ in modules

### nginx @ 1.30.7  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/nginx`
- Version basis: 'nginx version: nginx/1.30.7' in sbin/nginx

### samba @ 4.20.0  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/smbd`, `builtin.tgz!/usr/builtin/sbin/nmbd`, `builtin.tgz!/usr/builtin/sbin/winbindd`, `builtin.tgz!/usr/builtin/bin/smbclient`, `builtin.tgz!/usr/builtin/bin/net`, `builtin.tgz!/usr/builtin/lib/libsamba-util.so.0.0.1`, `builtin.tgz!/usr/builtin/lib/libwbclient.so.0.16`, `builtin.tgz!/usr/builtin/lib/samba/libsmbd-base-private-samba.so`, `initramfs!/usr/lib/libnss_winbind.so.2`, `builtin.tgz!/usr/builtin/lib/security/pam_winbind.so`
- Version basis: symbol version 'SAMBA_4.20.0_PRIVATE_SAMBA' in sbin/smbd and the samba libraries; '4.20.0' in libsamba-hostconfig.so.0.0.1

### talloc @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/samba/libtalloc-private-samba.so`
- Version basis: not stated in image: Samba-bundled private libtalloc (libtalloc-private-samba.so)

### tdb @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/samba/libtdb-private-samba.so`
- Version basis: not stated in image: Samba-bundled private libtdb

### tevent @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/samba/libtevent-private-samba.so`
- Version basis: not stated in image: Samba-bundled private libtevent

### ldb @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/samba/libldb-private-samba.so`
- Version basis: not stated in image: Samba-bundled private libldb

### heimdal @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/samba/libkrb5-private-samba.so`, `builtin.tgz!/usr/builtin/lib/samba/libhx509-private-samba.so`, `builtin.tgz!/usr/builtin/lib/samba/libhcrypto-private-samba.so`
- Version basis: not stated in image: Samba-bundled Heimdal (libhx509/libhcrypto/libroken/libwind-private-samba.so)

### proftpd @ 1.3.8b  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/proftpd`, `builtin.tgz!/usr/builtin/bin/ftpwho`
- Version basis: 'ProFTPD 1.3.8b standalone mode SHUTDOWN' in sbin/proftpd; build path source/proftpd-1.3.8b/

### netatalk @ 3.2.7  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/afpd`, `builtin.tgz!/usr/builtin/sbin/netatalk`, `builtin.tgz!/usr/builtin/sbin/cnid_metad`, `builtin.tgz!/usr/builtin/sbin/cnid_dbd`, `builtin.tgz!/usr/builtin/lib/libatalk.so.18.0.0`, `builtin.tgz!/usr/builtin/lib/uams_dhx2_pam.so`
- Version basis: build path source/netatalk-3.2.7/ in sbin/afpd and libatalk.so.18.0.0

### dnsmasq @ 2.90  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/dnsmasq`
- Version basis: 'dnsmasq-2.90' in sbin/dnsmasq

### avahi @ 0.8  (third-party, program, confidence high)
- Files: `initramfs!/usr/sbin/avahi-daemon`, `initramfs!/usr/lib/libavahi-core.so.7.1.0`, `initramfs!/usr/lib/libavahi-common.so.3.5.4`, `initramfs!/usr/lib/libavahi-client.so.3.2.9`, `builtin.tgz!/usr/builtin/sbin/avahi-browse`
- Version basis: 'avahi 0.8' in usr/sbin/avahi-daemon; build path source/avahi-0.8/

### nss-mdns @ 0.15.1  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libnss_mdns.so.2`
- Version basis: build path source/nss-mdns-0.15.1/ in libnss_mdns.so.2

### cups @ 2.4.7  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/cupsd`, `builtin.tgz!/usr/builtin/lib/libcups.so.2`, `builtin.tgz!/usr/builtin/lib/cups/daemon/cups-deviced`, `builtin.tgz!/usr/builtin/lib/cups/backend/usb`, `builtin.tgz!/usr/builtin/bin/lpstat`
- Version basis: 'CUPS/2.4.7' in libcups.so.2 and sbin/cupsd

### rsync @ 3.4.3  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/bin/rsync`
- Version basis: '3.4.3' version string in bin/rsync (next to the 'rsync' protocol strings)

### net-snmp @ 5.9.4  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/snmpd`, `builtin.tgz!/usr/builtin/lib/libnetsnmp.so.40.2.1`, `builtin.tgz!/usr/builtin/lib/libnetsnmpagent.so.40.2.1`, `builtin.tgz!/usr/builtin/lib/libnetsnmpmibs.so.40.2.1`
- Version basis: build path source/net-snmp-5.9.4/ in libnetsnmp.so.40.2.1 and sbin/snmpd

### ntp @ 4.2.8p17  (third-party, program, confidence high)
- Files: `initramfs!/usr/sbin/ntpdate`
- Version basis: build path source/ntp-4.2.8p17/ in usr/sbin/ntpdate

### open-iscsi @ 2.1.9  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/iscsid`, `builtin.tgz!/usr/builtin/sbin/iscsiadm`, `builtin.tgz!/usr/builtin/sbin/iscsistart`, `builtin.tgz!/usr/builtin/sbin/iscsiuio`, `builtin.tgz!/usr/builtin/lib/libopeniscsiusr.so.0.2.0`
- Version basis: build path source/open-iscsi-2.1.9/ in sbin/iscsid

### scst @ 3.8.0  (third-party, kernel-module, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/modules/scst.ko`, `builtin.tgz!/usr/builtin/lib/modules/iscsi-scst.ko`, `builtin.tgz!/usr/builtin/lib/modules/scst_vdisk.ko`, `builtin.tgz!/usr/builtin/sbin/iscsi-scstd`
- Version basis: modinfo 'version=3.8.0' in scst.ko / iscsi-scst.ko / scst_vdisk.ko; '3.8.0' in sbin/iscsi-scstd; build path source/scst-3.8/

### nfs-utils @ 2.6.4  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/rpc.mountd`, `builtin.tgz!/usr/builtin/sbin/rpc.statd`, `builtin.tgz!/usr/builtin/sbin/rpc.nfsd`, `builtin.tgz!/usr/builtin/sbin/exportfs`, `builtin.tgz!/usr/builtin/sbin/mount.nfs`, `builtin.tgz!/usr/builtin/sbin/showmount`, `initramfs!/usr/sbin/sm-notify`
- Version basis: 'Version 2.6.4 starting' in sbin/rpc.mountd, sbin/rpc.statd and usr/sbin/sm-notify

### rpcbind @ not stated in image  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/sbin/rpcbind`, `builtin.tgz!/usr/builtin/sbin/rpcinfo`
- Version basis: not stated in image: rpcbind daemon ('rpcbind: svc_sendreply'), release not stated

### libtirpc @ 1.3.4  (third-party, shared-lib, confidence high)
- Files: `initramfs!/lib64/libtirpc.so.3.0.0`
- Version basis: build path source/libtirpc-1.3.4/ in lib64/libtirpc.so.3.0.0

### libnsl @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/libnsl.so.3.0.0`
- Version basis: not stated in image: libnsl.so.3.0.0 (libnsl2, symbol LIBNSL_2.0)

### cifs-utils @ not stated in image  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/sbin/mount.cifs`
- Version basis: not stated in image: sbin/mount.cifs mount helper, version printed from a format string only

### openldap @ 2.6.7  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libldap.so.2.0.200`, `builtin.tgz!/usr/builtin/lib/liblber.so.2.0.200`, `builtin.tgz!/usr/builtin/bin/ldapsearch`, `builtin.tgz!/usr/builtin/bin/ldapmodify`
- Version basis: build path source/openldap-2.6.7/ in libldap.so.2.0.200

### nss-pam-ldapd @ 0.9.12  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/nslcd`, `initramfs!/lib64/libnss_ldap.so.2`, `builtin.tgz!/usr/builtin/lib/security/pam_ldap.so`
- Version basis: 'nss-pam-ldapd' and '0.9.12' in lib64/libnss_ldap.so.2; build path source/nss-pam-ldapd-0.9.12/ in sbin/nslcd

### inadyn @ 2.12.0  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/inadyn`
- Version basis: build path source/inadyn-2.12.0/ in sbin/inadyn

### miniupnpc @ 2.2.7  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libminiupnpc.so.17`, `builtin.tgz!/usr/builtin/sbin/upnpc-shared`
- Version basis: 'User-Agent: Ubuntu/24.04 UPnP/1.1 MiniUPnPc/2.2.7' in libminiupnpc.so.17

### libnatpmp @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libnatpmp.so.1`
- Version basis: not stated in image: libnatpmp.so.1 present

### libwebsockets @ 4.5  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libwebsockets.so.21`
- Version basis: build path source/libwebsockets-4.5/ in libwebsockets.so.21 (major.minor only)

### libdatachannel @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libdatachannel.so`
- Version basis: not stated in image: 'Server: libdatachannel' in libdatachannel.so

### wget2 @ 2.1.0  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/wget2`, `builtin.tgz!/usr/builtin/lib/libwget.so.2.0.0`
- Version basis: 'GNU Wget2 2.1.0 - multithreaded metalink/file/website downloader' in bin/wget2

### curl @ 8.7.1  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/bin/curl`, `initramfs!/usr/lib/libcurl.so.4.8.0`
- Version basis: build path source/curl-8.7.1/ in usr/lib/libcurl.so.4.8.0; the version banner itself reads 'libcurl/8.7.0-DEV' and 'curl 8.7.0-DEV (aarch64-asustor_arm64_2024.04.26-linux-gnu)'

### msmtp @ 1.8.25  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/msmtp`
- Version basis: '1.8.25' next to 'msmtp' strings in bin/msmtp

### mutt @ 2.2.13  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/mutt`
- Version basis: '2.2.13' and build path source/mutt-2.2.13/ in bin/mutt

### gsasl @ 1.10.0  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libgsasl.so.7.10.0`
- Version basis: '1.10.0' in libgsasl.so.7.10.0

### libntlm @ 1.8  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libntlm.so.0.0.23`
- Version basis: 'libntlm 1.8' in libntlm.so.0.0.23

### opentftp @ 1.66  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/sbin/opentftpd`
- Version basis: 'TFTP Server SinglePort Version 1.66 Unix Built 2003' in sbin/opentftpd

### wsdd2 @ not stated in image  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/sbin/wsdd2`
- Version basis: not stated in image: sbin/wsdd2 ('There is already a "wsdd2" process')

### libmaxminddb @ 1.9.1  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/sbin/mmdblookup`
- Version basis: '1.9.1' near the usage text in sbin/mmdblookup

### iptables @ 1.8.10  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/xtables-multi`, `builtin.tgz!/usr/builtin/lib/libxtables.so.12.7.0`, `builtin.tgz!/usr/builtin/lib/libip4tc.so.2.0.0`, `builtin.tgz!/usr/builtin/lib/libip6tc.so.2.0.0`, `builtin.tgz!/usr/builtin/lib/xtables/libxt_tcp.so`
- Version basis: '1.8.10 (legacy)' in sbin/xtables-multi

### nftables @ 1.0.9  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/nft`, `builtin.tgz!/usr/builtin/lib/libnftables.so.1.1.0`
- Version basis: build path source/nftables-1.0.9/ in libnftables.so.1.1.0

### libnftnl @ 1.2.6  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libnftnl.so.11.6.0`
- Version basis: build path source/libnftnl-1.2.6/ in libnftnl.so.11.6.0

### libmnl @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/lib/libmnl.so.0.2.0`
- Version basis: not stated in image: libmnl.so.0.2.0 (symbol versions up to LIBMNL_1.2)

### libnetfilter_conntrack @ 1.0.9  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libnetfilter_conntrack.so.3.8.0`
- Version basis: build path source/libnetfilter_conntrack-1.0.9/

### libnfnetlink @ 1.0.2  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libnfnetlink.so.0.2.0`
- Version basis: build path source/libnfnetlink-1.0.2/

### libnetfilter_acct @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libnetfilter_acct.so.1.0.0`
- Version basis: not stated in image: libnetfilter_acct.so.1.0.0 present

### libnetfilter_log @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libnetfilter_log.so.1.2.0`
- Version basis: not stated in image: libnetfilter_log.so.1.2.0 present

### conntrack-tools @ 1.4.8  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/conntrack`
- Version basis: build path source/conntrack-tools-1.4.8/ in sbin/conntrack

### ulogd @ 2.0.8  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/ulogd`, `builtin.tgz!/usr/builtin/lib/ulogd/ulogd_inppkt_NFLOG.so`
- Version basis: build path source/ulogd-2.0.8/ in sbin/ulogd

### libnl @ 3.9.0  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libnl-3.so.200.26.0`, `builtin.tgz!/usr/builtin/lib/libnl-genl-3.so.200.26.0`, `builtin.tgz!/usr/builtin/lib/libnl-route-3.so.200.26.0`
- Version basis: build path source/libnl-3.9.0/ in libnl-3.so.200.26.0

### iproute2 @ 6.8.0  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/ip`
- Version basis: 'ip utility, iproute2-%s' with '6.8.0' in bin/ip

### ethtool @ 6.7  (third-party, program, confidence high)
- Files: `initramfs!/sbin/ethtool`
- Version basis: build path source/ethtool-6.7/ in sbin/ethtool

### dhcp @ 4.4.3  (third-party, program, confidence high)
- Files: `initramfs!/sbin/dhclient`
- Version basis: build path source/dhcp-4.4.3/ in sbin/dhclient

### wide-dhcpv6 @ not stated in image  (third-party, program, confidence medium)
- Files: `initramfs!/usr/sbin/dhcp6c`, `initramfs!/usr/sbin/dhcp6ctl`
- Version basis: not stated in image: usr/sbin/dhcp6c and dhcp6ctl (WIDE DHCPv6 client tools), no release string

### ppp @ 2.5.0  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/pppd`, `builtin.tgz!/usr/builtin/lib/pppd/2.5.0/radius.so`, `builtin.tgz!/usr/builtin/var/pppd/pppd`
- Version basis: '2.5.0' in sbin/pppd; plugin directory lib/pppd/2.5.0/

### rp-pppoe @ not stated in image  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/sbin/pppoe`, `builtin.tgz!/usr/builtin/sbin/pppoe-relay`
- Version basis: not stated in image: 'rp-pppoe-%s' format string and 'https://dianne.skoll.ca/projects/rp-pppoe/' in sbin/pppoe

### pptp @ 1.10.0  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/pptp`
- Version basis: 'pptp version 1.10.0' in bin/pptp

### openvpn @ 2.6.10  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/openvpn`
- Version basis: 'OpenVPN 2.6.10 aarch64-asustor_arm64_2024.04.26-linux-gnu [SSL (OpenSSL)] [LZO] ...' in bin/openvpn

### wireguard-tools @ 1.0.20260223  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/bin/wg`
- Version basis: 'wireguard-tools v%s' with '1.0.20260223' in bin/wg

### wpa_supplicant @ not stated in image  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/sbin/wpa_supplicant`, `builtin.tgz!/usr/builtin/sbin/wpa_cli`
- Version basis: not stated in image: 'wpa_supplicant v%s' format string only in sbin/wpa_supplicant

### wireless-tools @ not stated in image  (third-party, program, confidence medium)
- Files: `initramfs!/usr/sbin/iwconfig`, `initramfs!/usr/sbin/iwlist`, `initramfs!/usr/lib/libiw.so.30`
- Version basis: not stated in image: iwconfig/iwlist with libiw.so.30 (Wireless Tools v30 library ABI, release not stated)

### usbip @ 3.0  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/sbin/usbip`, `builtin.tgz!/usr/builtin/sbin/usbipd`, `builtin.tgz!/usr/builtin/lib/libusbip.so.0.0.1`
- Version basis: build path source/usbip-3.0/ in sbin/usbip

### usb-modeswitch @ 2.6.0  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/sbin/usb_modeswitch`
- Version basis: '2.6.0' in sbin/usb_modeswitch

### e2fsprogs @ 1.47.0  (third-party, program, confidence high)
- Files: `initramfs!/sbin/e2fsck`, `initramfs!/sbin/mke2fs`, `initramfs!/sbin/tune2fs`, `initramfs!/sbin/resize2fs`, `initramfs!/sbin/dumpe2fs`, `initramfs!/sbin/badblocks`, `initramfs!/usr/lib/libext2fs.so.2.4`, `initramfs!/usr/lib/libe2p.so.2.3`, `initramfs!/usr/lib/libcom_err.so.2.1`
- Version basis: 'EXT2FS Library version 1.47.0' in usr/lib/libext2fs.so.2.4; build path source/e2fsprogs-1.47.0/ in sbin/e2fsck

### util-linux @ 2.40  (third-party, program, confidence high)
- Files: `initramfs!/sbin/blkid`, `initramfs!/usr/lib/libblkid.so.1.1.0`, `initramfs!/usr/lib/libuuid.so.1.3.0`, `builtin.tgz!/usr/builtin/lib/libmount.so.1.1.0`, `builtin.tgz!/usr/builtin/sbin/taskset`
- Version basis: 'util-linux 2.40' in sbin/blkid and sbin/taskset; build path source/util-linux-2.40/

### mdadm @ 4.3  (third-party, program, confidence high)
- Files: `initramfs!/sbin/mdadm`
- Version basis: 'mdadm - v4.3 - 2024-02-15' in sbin/mdadm

### lvm2 @ 2.03.22  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/lvm`, `builtin.tgz!/usr/builtin/sbin/dmsetup`, `builtin.tgz!/usr/builtin/lib/libdevmapper.so.1.02`, `builtin.tgz!/usr/builtin/lib/libdevmapper-event.so.1.02`
- Version basis: '2.03.22(2) (2023-08-02)' in sbin/lvm; libdevmapper '1.02.196 (2023-08-02)'; build path source/lvm2-2.03.22/

### btrfs-progs @ 6.8  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/postinitfs/sbin/btrfs`, `builtin.tgz!/usr/builtin/postinitfs/sbin/mkfs.btrfs`, `builtin.tgz!/usr/builtin/sbin/btrfs-convert`, `builtin.tgz!/usr/builtin/sbin/btrfs-find-root`
- Version basis: 'btrfs-progs v6.8' in postinitfs/sbin/btrfs

### exfat-utils @ 1.4.0  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/fsck.exfat`, `builtin.tgz!/usr/builtin/sbin/mkfs.exfat`, `builtin.tgz!/usr/builtin/sbin/exfatlabel`, `builtin.tgz!/usr/builtin/sbin/dumpexfat`
- Version basis: '1.4.0' and 'Copyright (C) 2011-2023  Andrew Nayenko' in sbin/fsck.exfat and sbin/mkfs.exfat

### fuse-exfat @ 1.4.0  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/mount.exfat-fuse`
- Version basis: 'FUSE exfat %s (libfuse%d)', '1.4.0' and 'Copyright (C) 2010-2023  Andrew Nayenko' in sbin/mount.exfat-fuse

### fuse @ 3.16.2  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libfuse3.so.3.16.2`
- Version basis: build path source/fuse-3.16.2/ in usr/lib/libfuse3.so.3.16.2

### dosfstools @ 4.2  (third-party, program, confidence high)
- Files: `initramfs!/sbin/fsck.fat`, `initramfs!/sbin/mkfs.fat`, `initramfs!/sbin/fatlabel`
- Version basis: 'fsck.fat 4.2 (2021-01-31)' in sbin/fsck.fat

### gptfdisk @ 1.0.10  (third-party, program, confidence medium)
- Files: `initramfs!/sbin/sgdisk`, `builtin.tgz!/usr/builtin/sbin/gdisk`
- Version basis: 'GPT fdisk (sgdisk) version ' and '1.0.10' in sbin/sgdisk

### parted @ 3.6  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/parted`, `builtin.tgz!/usr/builtin/lib/libparted.so.2.0.5`
- Version basis: build path source/parted-3.6/ in sbin/parted

### smartmontools @ 7.4  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/smartctl`
- Version basis: 'smartmontools release 7.4 dated 2023-08-01 at 10:59:45 UTC' in sbin/smartctl

### hdparm @ 9.65  (third-party, program, confidence high)
- Files: `initramfs!/sbin/hdparm`
- Version basis: 'v9.65' in sbin/hdparm

### quota-tools @ not stated in image  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/sbin/quotacheck`, `builtin.tgz!/usr/builtin/sbin/quotaon`, `builtin.tgz!/usr/builtin/sbin/edquota`, `builtin.tgz!/usr/builtin/sbin/repquota`, `builtin.tgz!/usr/builtin/sbin/setquota`
- Version basis: not stated in image: quotacheck ('Utility for checking and repairing quota files.')

### ecryptfs-utils @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libecryptfs.so.1.0.0`, `builtin.tgz!/usr/builtin/sbin/mount.ecryptfs`, `builtin.tgz!/usr/builtin/sbin/ecryptfs-wrap-passphrase`
- Version basis: not stated in image: libecryptfs.so.1.0.0 and the ecryptfs helpers

### libaio @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/libaio.so.1.0.2`
- Version basis: not stated in image: libaio.so.1.0.2 (symbol versions LIBAIO_0.1..0.5)

### libsysfs @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libsysfs.so.2.0.1`
- Version basis: not stated in image: libsysfs.so.2.0.1 present

### mlocate @ 0.26  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/locate`, `builtin.tgz!/usr/builtin/bin/updatedb`
- Version basis: build path source/mlocate-0.26/ in bin/locate

### libcdio @ 2.1.0  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libcdio.so.19.0.0`, `builtin.tgz!/usr/builtin/lib/libiso9660.so.11.0.0`
- Version basis: '2.1.0 x86_64-pc-linux-gnu' version string in libcdio.so.19.0.0

### systemd @ 255  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/udevadm`, `builtin.tgz!/usr/builtin/lib/libsystemd-shared-255.so`, `initramfs!/usr/lib/libsystemd.so.0.38.0`, `initramfs!/usr/lib/libudev.so.1.7.8`
- Version basis: 'systemd 255 (255)' format in libsystemd-shared-255.so; build path source/systemd-255/ in libudev.so.1.7.8

### udev @ 182  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/var/pppd/libudev.so.0`
- Version basis: build path /asustor/branch4_3_2024_12_09/arm64rt2/source/udev-182/src/libudev.c in var/pppd/libudev.so.0 (library carried over from an ADM 4.3 build)

### dbus @ 1.15.4  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/bin/dbus-daemon`, `initramfs!/usr/lib/libdbus-1.so.3.36.0`, `builtin.tgz!/usr/builtin/bin/dbus-send`
- Version basis: '1.15.4' in usr/bin/dbus-daemon; build path source/dbus-1.15.4/ in libdbus-1.so.3.36.0

### dbus-glib @ 0.100.2  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libdbus-glib-1.so.2.2.2`
- Version basis: build path source/dbusglib-0.100.2/ in libdbus-glib-1.so.2.2.2

### glib @ 2.80.0  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libglib-2.0.so.0.8000.0`, `initramfs!/usr/lib/libgmodule-2.0.so.0.8000.0`, `builtin.tgz!/usr/builtin/lib/libgio-2.0.so.0.8000.0`, `builtin.tgz!/usr/builtin/lib/libgobject-2.0.so.0.8000.0`
- Version basis: build path source/glib-2.80.0/ in libglib-2.0.so.0.8000.0

### sudo @ 1.9.17p1  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/sudo`, `builtin.tgz!/usr/builtin/bin/sudoreplay`, `builtin.tgz!/usr/builtin/libexec/sudo/sudoers.so`, `builtin.tgz!/usr/builtin/libexec/sudo/libsudo_util.so.0.0.0`, `builtin.tgz!/usr/builtin/sbin/visudo`
- Version basis: build path source/sudo-1.9.17p1/ in bin/sudo

### shadow @ 4.15.1  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/useradd`, `builtin.tgz!/usr/builtin/sbin/usermod`, `builtin.tgz!/usr/builtin/sbin/groupadd`, `builtin.tgz!/usr/builtin/sbin/chpasswd`, `builtin.tgz!/usr/builtin/bin/gpasswd`
- Version basis: build path source/shadow-4.15.1/ in sbin/useradd and siblings

### linux-pam @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/lib64/libpam.so.0.85.1`, `initramfs!/usr/lib/security/pam_unix.so`, `initramfs!/usr/sbin/unix_chkpwd`
- Version basis: not stated in image: libpam.so.0.85.1 (symbol versions up to LIBPAM_MODUTIL_1.4.1), pam_unix etc.

### google-authenticator-libpam @ 1.09  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/google-authenticator`, `initramfs!/usr/lib/security/pam_google_authenticator.so`
- Version basis: build path source/google-authenticator-libpam-1.09/ in bin/google-authenticator

### rsyslog @ 8.2404.0  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/sbin/rsyslogd`, `builtin.tgz!/usr/builtin/lib/rsyslog/imuxsock.so`, `builtin.tgz!/usr/builtin/lib/rsyslog/lmnet.so`
- Version basis: build path source/rsyslog-8.2404.0/ in sbin/rsyslogd and lib/rsyslog/*.so

### libfastjson @ 1.2304.0  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libfastjson.so.4.3.0`
- Version basis: build path source/libfastjson-1.2304.0/

### libestr @ 0.1.11  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libestr.so.0.0.0`
- Version basis: '0.1.11' in libestr.so.0.0.0

### logrotate @ 3.21.0  (third-party, program, confidence high)
- Files: `initramfs!/usr/sbin/logrotate`
- Version basis: 'logrotate 3.21.0 - Copyright (C) 1995-2001 Red Hat, Inc.' in usr/sbin/logrotate

### sysstat @ 12.7.5  (third-party, program, confidence medium)
- Files: `initramfs!/bin/iostat`, `initramfs!/bin/mpstat`, `initramfs!/bin/pidstat`, `initramfs!/bin/cifsiostat`
- Version basis: 'sysstat version %s' with '12.7.5' in bin/iostat

### htop @ 3.3.0  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/htop`
- Version basis: 'htop 3.3.0 - (C) 2004-2019 Hisham Muhammad. (C) 2020-2024 htop dev team.' in bin/htop

### coreutils @ 9.4  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/toolkit/df`, `builtin.tgz!/usr/builtin/toolkit/date`
- Version basis: build path source/coreutils-9.4/ in toolkit/df

### kmod @ 32  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libkmod.so.2.4.2`
- Version basis: build path source/kmod-32/ in usr/lib/libkmod.so.2.4.2

### libdaemon @ 0.14  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libdaemon.so.0.5.0`
- Version basis: build path source/libdaemon-0.14/

### libgtop @ 2.41.3  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libgtop-2.0.so.11.1.0`
- Version basis: '2.41.3' and build path source/libgtop-2.41.3/

### dmidecode @ not stated in image  (third-party, program, confidence medium)
- Files: `initramfs!/usr/sbin/dmidecode`
- Version basis: not stated in image: 'dmidecode %s' format string only

### pciutils @ 3.12.0  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/libpci.so.3.12.0`
- Version basis: library file name libpci.so.3.12.0 (pciutils installs libpci.so.<release>); no release string

### libusb @ 1.0.26  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libusb-1.0.so.0.3.0`
- Version basis: build path source/libusb-1.0.26/ in usr/lib/libusb-1.0.so.0.3.0

### libusb-compat @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/libusb-0.1.so.4.4.4`
- Version basis: not stated in image: libusb-0.1.so.4.4.4 present

### libpcap @ 1.10.4  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libpcap.so.1.10.4`
- Version basis: 'libpcap version 1.10.4 (with TPACKET_V3)' in usr/lib/libpcap.so.1.10.4

### nut @ 2.8.0  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/postinitfs/usr/sbin/upsd`, `builtin.tgz!/usr/builtin/postinitfs/usr/sbin/upsmon`, `builtin.tgz!/usr/builtin/postinitfs/usr/bin/usbhid-ups`, `builtin.tgz!/usr/builtin/postinitfs/usr/lib/libupsclient.so.6.0.0`, `builtin.tgz!/usr/builtin/postinitfs/usr/lib/libnutclient.so.2.0.0`
- Version basis: build path source/nut-2.8.0/ in postinitfs/usr/sbin/upsd and drivers

### u-boot-tools @ not stated in image  (third-party, program, confidence medium)
- Files: `initramfs!/usr/sbin/fw_printenv`
- Version basis: not stated in image: 'fw_printenv/fw_setenv, a command line interface to U-Boot environment'

### bsdiff @ not stated in image  (third-party, program, confidence medium)
- Files: `initramfs!/bin/bsdiff`, `initramfs!/bin/bspatch`
- Version basis: not stated in image: bin/bsdiff and bin/bspatch present

### file @ 5.45  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/file`, `builtin.tgz!/usr/builtin/lib/libmagic.so.1.0.0`
- Version basis: build path source/file-5.45/src/apprentice.c in libmagic.so.1.0.0

### gettext @ 0.22.5  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libgettextlib-0.22.5.so`, `builtin.tgz!/usr/builtin/lib/libgettextsrc-0.22.5.so`, `builtin.tgz!/usr/builtin/lib/libgettextpo.so.0.5.10`
- Version basis: library file names libgettextlib-0.22.5.so; build path source/gettext-0.22.5/

### libiconv @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/libiconv.so.2.6.1`, `initramfs!/usr/lib/libcharset.so.1.0.0`, `initramfs!/usr/bin/iconv`
- Version basis: not stated in image: GNU libiconv (libiconv.so.2.6.1, libiconv_open), release string not present

### pcre2 @ 10.43  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libpcre2-8.so.0.12.0`
- Version basis: '10.43 2024-02-16' in usr/lib/libpcre2-8.so.0.12.0

### pcre @ 8.44  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/var/pppd/libpcre.so.1`
- Version basis: '8.44 2020-02-12' in var/pppd/libpcre.so.1

### libffi @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/lib/libffi.so.8.1.3`, `builtin.tgz!/usr/builtin/var/pppd/libffi.so.7`
- Version basis: not stated in image: libffi.so.8.1.3 (and an older libffi.so.7 in var/pppd)

### ncurses @ 6.4  (third-party, shared-lib, confidence high)
- Files: `initramfs!/lib/libtinfow.so.6.4`, `builtin.tgz!/usr/builtin/lib/libncursesw.so.6.4`
- Version basis: 'ncurses 6.4.20221231' in lib/libtinfow.so.6.4

### readline @ 8.2  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libreadline.so.8.2`
- Version basis: library file name libreadline.so.8.2; no release string

### popt @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/libpopt.so.0.0.2`
- Version basis: not stated in image: libpopt.so.0.0.2 present

### acl @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/libacl.so.1.1.2302`
- Version basis: not stated in image: libacl.so.1.1.2302 present

### attr @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/libattr.so.1.1.2502`
- Version basis: not stated in image: libattr.so.1.1.2502 present

### libcap @ 2.69  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/libcap.so.2.69`
- Version basis: library file name libcap.so.2.69 (libcap names the library by release); no release string

### libcap-ng @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libcap-ng.so.0.0.0`
- Version basis: not stated in image: libcap-ng.so.0.0.0 present

### libidn2 @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/libidn2.so.0.4.0`
- Version basis: not stated in image: libidn2.so.0.4.0 (symbol versions up to IDN2_2.3.5)

### inih @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `initramfs!/usr/lib/libinih.so.0`, `initramfs!/usr/lib/libINIReader.so.0`
- Version basis: not stated in image: libinih.so.0 / libINIReader.so.0 present

### json-c @ 0.17  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libjson-c.so.5.3.0`
- Version basis: build path source/json-c-0.17/ and symbol version JSONC_0.17 in usr/lib/libjson-c.so.5.3.0

### jansson @ 2.14  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libjansson.so.4.14.0`
- Version basis: build path source/jansson-2.14/

### expat @ 2.9.0  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libexpat.so.1.13.0`
- Version basis: 'expat_2.9.0' and build path source/expat-2.9.0/ in usr/lib/libexpat.so.1.13.0

### libxml2 @ 2.12.6  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libxml2.so.2.12.6`
- Version basis: '21206' and build path source/libxml2-2.12.6/ in libxml2.so.2.12.6

### sqlite @ 3.45.3  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libsqlite3.so.0.8.6`
- Version basis: '3.45.3' and source id '2024-04-15 13:34:05 8653b758870e6ef0...' in usr/lib/libsqlite3.so.0.8.6

### berkeley-db @ 18.1.40  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libdb-18.1.so`, `builtin.tgz!/usr/builtin/lib/libdb_cxx-18.1.so`, `builtin.tgz!/usr/builtin/lib/libdb_stl-18.1.so`
- Version basis: library file names libdb-18.1.so; build path source/db-18.1.40/ in libdb_stl-18.1.so

### gdbm @ 1.23  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libgdbm.so.6.0.0`
- Version basis: 'GDBM version 1.23. 04/02/2022' in libgdbm.so.6.0.0

### mariadb-connector-c @ 3.3.9  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/mariadb/libmariadb.so.3`, `builtin.tgz!/usr/builtin/lib/mariadb/plugin/caching_sha2_password.so`, `builtin.tgz!/usr/builtin/bin/mariadb_config`
- Version basis: '3.3.9' in lib/mariadb/libmariadb.so.3

### apr @ 1.7.4  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libapr-1.so.0.7.4`
- Version basis: build path source/apr-1.7.4/ in libapr-1.so.0.7.4

### apr-util @ 1.6.3  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libaprutil-1.so.0.6.3`
- Version basis: build path source/apr-util-1.6.3/

### libevent @ 2.1.12  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libevent-2.1.so.7.0.1`, `builtin.tgz!/usr/builtin/lib/libevent_openssl-2.1.so.7.0.1`, `builtin.tgz!/usr/builtin/lib/libevent_pthreads-2.1.so.7.0.1`
- Version basis: build path source/libevent-2.1.12-stable/

### libconfuse @ 3.3  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libconfuse.so.2.1.0`
- Version basis: build path source/confuse-3.3/ in libconfuse.so.2.1.0

### libtool @ 2.4.7  (third-party, shared-lib, confidence high)
- Files: `initramfs!/usr/lib/libltdl.so.7.3.2`
- Version basis: build path source/libtool-2.4.7/ in usr/lib/libltdl.so.7.3.2

### boost @ 1.84.0  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libboost_filesystem.so.1.84.0`, `builtin.tgz!/usr/builtin/lib/libboost_system.so.1.84.0`, `builtin.tgz!/usr/builtin/lib/libboost_regex.so.1.84.0`, `builtin.tgz!/usr/builtin/lib/libboost_program_options.so.1.84.0`, `builtin.tgz!/usr/builtin/lib/libboost_atomic.so.1.84.0`
- Version basis: library file names libboost_*.so.1.84.0

### icu @ 74.2  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libicuuc.so.74.2`, `builtin.tgz!/usr/builtin/lib/libicui18n.so.74.2`, `builtin.tgz!/usr/builtin/lib/libicudata.so.74.2`, `builtin.tgz!/usr/builtin/lib/libicuio.so.74.2`
- Version basis: library file names libicu*.so.74.2; symbols in namespace icu_74

### yaml-cpp @ 0.8.0  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libyaml-cpp.so.0.8.0`
- Version basis: library file name libyaml-cpp.so.0.8.0

### qr-code-generator @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libqrcodegen.so`
- Version basis: not stated in image: libqrcodegen.so present

### ffmpeg @ 7.1.5  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/ffmpeg-mini`, `builtin.tgz!/usr/builtin/lib/libavcodec-mini.so.61`, `builtin.tgz!/usr/builtin/lib/libavformat-mini.so.61`, `builtin.tgz!/usr/builtin/lib/libavutil-mini.so.59`, `builtin.tgz!/usr/builtin/lib/libavfilter-mini.so.10`, `builtin.tgz!/usr/builtin/lib/libswscale-mini.so.8`, `builtin.tgz!/usr/builtin/lib/libswresample-mini.so.5`
- Version basis: 'FFmpeg version 7.1.5' in libavcodec-mini.so.61 / libavformat-mini.so.61; build path source/ffmpeg-7.1.5/

### ffmpeg @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/bin/ffmpeg`, `builtin.tgz!/usr/builtin/bin/ffprobe`, `builtin.tgz!/usr/builtin/lib/libavcodec.so.58.35.100`, `builtin.tgz!/usr/builtin/lib/libavformat.so.58.20.100`, `builtin.tgz!/usr/builtin/lib/libavutil.so.56.22.100`, `builtin.tgz!/usr/builtin/lib/libavfilter.so.7.40.101`, `builtin.tgz!/usr/builtin/lib/libavdevice.so.58.5.100`, `builtin.tgz!/usr/builtin/lib/libswscale.so.5.3.100`, `builtin.tgz!/usr/builtin/lib/libswresample.so.3.3.100`
- Version basis: not stated in image: second, older FFmpeg: 'FFmpeg version 4eccd0fb' (git hash) and 'Lavc58.35.100' in libavcodec.so.58.35.100

### x264 @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libx264.so.164`
- Version basis: not stated in image: libx264.so.164 ('x264 - core %d%s'); build path source/x264-3173/ (build number 3173, core 164)

### libvpx @ 1.7.0  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libvpx.so.5.0.0`
- Version basis: 'WebM Project VP9 Encoder v1.7.0' in libvpx.so.5.0.0

### dav1d @ 1.5.3  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libdav1d.so.7.0.0`
- Version basis: '1.5.3' in libdav1d.so.7.0.0

### fdk-aac @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libfdk-aac.so.2.0.3`
- Version basis: not stated in image: libfdk-aac.so.2.0.3 ('FDK Tools')

### libde265 @ 1.1.3  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libde265.so.0.2.3`
- Version basis: build path source/libde265-1.1.3/

### libheif @ 1.23.5  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libheif.so.1.23.5`
- Version basis: build path source/libheif-1.23.5/; libheif.so.1.23.5

### imagemagick @ 7.1.2-13  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/magick`, `builtin.tgz!/usr/builtin/lib/libMagickCore-7.Q8HDRI.so.10.0.2`, `builtin.tgz!/usr/builtin/lib/libMagickWand-7.Q8HDRI.so.10.0.2`, `builtin.tgz!/usr/builtin/lib/libMagick++-7.Q8HDRI.so.5.0.0`, `builtin.tgz!/usr/builtin/lib/ImageMagick-7.1.2/modules-Q8HDRI/coders/png.so`
- Version basis: build path source/ImageMagick-7.1.2-13/ in the coder modules; module dir lib/ImageMagick-7.1.2

### libpng @ 1.6.43  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libpng16.so.16.43.0`
- Version basis: 'libpng version 1.6.43' in libpng16.so.16.43.0

### libjpeg @ 9f  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libjpeg.so.9.6.0`
- Version basis: '9f  14-Jan-2024' and 'Copyright (C) 2024, Thomas G. Lane, Guido Vollbeding' in libjpeg.so.9.6.0 (IJG libjpeg)

### libtiff @ 4.6.0  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libtiff.so.6.0.2`
- Version basis: build path source/tiff-4.6.0/ in libtiff.so.6.0.2

### lcms2 @ 2.16  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/liblcms2.so.2.0.16`
- Version basis: build path source/lcms2-2.16/

### libwebp @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libwebp.so.7.1.9`, `builtin.tgz!/usr/builtin/lib/libwebpmux.so.3.1.0`, `builtin.tgz!/usr/builtin/lib/libwebpdemux.so.2.0.15`, `builtin.tgz!/usr/builtin/lib/libsharpyuv.so.0.1.0`, `builtin.tgz!/usr/builtin/bin/cwebp`, `builtin.tgz!/usr/builtin/bin/dwebp`
- Version basis: not stated in image: libwebp.so.7.1.9 and cwebp/dwebp tools; release printed from an integer only

### freetype @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libfreetype.so.6.20.1`
- Version basis: not stated in image: libfreetype.so.6.20.1 present

### fontconfig @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libfontconfig.so.1.12.1`
- Version basis: not stated in image: libfontconfig.so.1.12.1 ('Fontconfig error: ...')

### poppler @ 24.04.0  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libpoppler.so.136.0.0`, `builtin.tgz!/usr/builtin/bin/pdftops`
- Version basis: build path source/poppler-24.04.0/ in libpoppler.so.136.0.0

### libraw @ 0.21.2  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libraw.so.23.0.0`, `builtin.tgz!/usr/builtin/lib/libraw_r.so.23.0.0`
- Version basis: '0.21.2-Release' in libraw.so.23.0.0

### dcraw @ 9.26  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/dcraw`
- Version basis: 'dcraw v9.26' in bin/dcraw

### ufraw @ 0.22  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/ufraw-batch`
- Version basis: build path source/ufraw-0.22/ in bin/ufraw-batch

### exiv2 @ 0.28.8  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libexiv2.so.0.28.8`, `builtin.tgz!/usr/builtin/bin/exiv2`
- Version basis: build path source/exiv2-0.28.8/; libexiv2.so.0.28.8

### taglib @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libtag.so.2.0.1`
- Version basis: not stated in image: libtag.so.2.0.1 (TagLib C++ symbols)

### libsndfile @ 1.2.2  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libsndfile.so.1.0.37`
- Version basis: build path source/libsndfile-1.2.2/

### alsa-lib @ 1.2.11  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libasound.so.2.0.0`, `builtin.tgz!/usr/builtin/lib/libatopology.so.2.0.0`, `builtin.tgz!/usr/builtin/bin/aserver`
- Version basis: build path source/alsa-lib-1.2.11/ in libasound.so.2.0.0

### libmtp @ 1.1.21  (third-party, shared-lib, confidence high)
- Files: `builtin.tgz!/usr/builtin/lib/libmtp.so.9.4.0`
- Version basis: build path source/libmtp-1.1.21/

### bluez @ not stated in image  (third-party, program, confidence medium)
- Files: `builtin.tgz!/usr/builtin/sbin/bluetoothd`, `builtin.tgz!/usr/builtin/lib/libbluetooth.so.3.19.12`
- Version basis: not stated in image: sbin/bluetoothd and libbluetooth.so.3.19.12, no release string

### bluez-alsa @ 4.3.1  (third-party, program, confidence high)
- Files: `builtin.tgz!/usr/builtin/bin/bluealsa`, `builtin.tgz!/usr/builtin/bin/bluealsa-aplay`, `builtin.tgz!/usr/builtin/lib/alsa-lib/libasound_module_pcm_bluealsa.so`
- Version basis: 'v4.3.1' in bin/bluealsa

### sbc @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/libsbc.so.1.3.1`
- Version basis: not stated in image: libsbc.so.1.3.1 (symbol versions SBC_1.0..SBC_1.3)

### rtmpdump @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/librtmp.so.1`
- Version basis: not stated in image: librtmp.so.1 present

### rtl8188eu @ 5.3.9_28540.20180627  (third-party, kernel-module, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/modules/8188eu.ko`
- Version basis: modinfo 'version=v5.3.9_28540.20180627' in 8188eu.ko; build path source/rtl8188eu-5.3.9.2/

### rtl8192fu @ 5.8.6.2_35538.20191028  (third-party, kernel-module, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/modules/8192fu.ko`
- Version basis: modinfo 'version=v5.8.6.2_35538.20191028_COEX20190910-0d02' in 8192fu.ko

### rtl8812au @ 5.13.6-15-gc40b977e2.20210629  (third-party, kernel-module, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/modules/8812au.ko`
- Version basis: modinfo 'version=v5.13.6-15-gc40b977e2.20210629' in 8812au.ko

### rtl8814au @ 5.8.5.1_35583.20191029  (third-party, kernel-module, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/modules/8814au.ko`
- Version basis: modinfo 'version=v5.8.5.1_35583.20191029' in 8814au.ko

### rtl8821au @ 5.12.5.2-0-g70054197b.20210708  (third-party, kernel-module, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/modules/8821au.ko`
- Version basis: modinfo 'version=v5.12.5.2-0-g70054197b.20210708_COEX20190509-6d6f' in 8821au.ko (build path source/rtl8811au-20240723/)

### rtl8852au @ 1.15.0.1-0-g487ee886.20210714  (third-party, kernel-module, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/modules/8852au.ko`
- Version basis: modinfo 'version=v1.15.0.1-0-g487ee886.20210714' in 8852au.ko

### rtl88x2bu @ 5.13.1-20-gbd7c7eb9d.20210702  (third-party, kernel-module, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/modules/88x2bu.ko`
- Version basis: modinfo 'version=v5.13.1-20-gbd7c7eb9d.20210702_COEX20210316-18317b7b' in 88x2bu.ko

### cryptodev-linux @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `builtin.tgz!/usr/builtin/lib/modules/cryptodev.ko`
- Version basis: not stated in image: modinfo 'description=CryptoDev driver', 'author=Nikos Mavrogiannopoulos'

### extjs @ 4.0.7  (third-party, web-asset, confidence high)
- Files: `builtin.tgz!/usr/builtin/webman/libs/ext-4.0.7/ext-all.js`
- Version basis: directory webman/libs/ext-4.0.7 and '4.0.7' in ext-all.js

### extjs @ 5.0.1  (third-party, web-asset, confidence medium)
- Files: `initramfs!/usr/webman/jslibs/ext-5.0.1/ext-all.js`
- Version basis: directory usr/webman/jslibs/ext-5.0.1 ('5.0.1255' build string in ext-all.js)

### d3 @ 5.4.0  (third-party, web-asset, confidence high)
- Files: `builtin.tgz!/usr/builtin/webman/libs/d3/d3.v5.min.js`
- Version basis: '// https://d3js.org Version 5.4.0. Copyright 2018 Mike Bostock.' in d3.v5.min.js

### pica @ 9.0.1  (third-party, web-asset, confidence high)
- Files: `builtin.tgz!/usr/builtin/webman/libs/pica/pica.js`
- Version basis: 'version 9.0.1' header comment in pica.js

### prototype @ 1.7  (third-party, web-asset, confidence high)
- Files: `builtin.tgz!/usr/builtin/webman/libs/prototype-1.7/prototype-min.js`
- Version basis: 'var Prototype={Version:"1.7"' in prototype-min.js

### headjs @ 0.99  (third-party, web-asset, confidence medium)
- Files: `builtin.tgz!/usr/builtin/webman/libs/headjs-0.99/head.min.js`
- Version basis: directory name webman/libs/headjs-0.99 only

### flotr2 @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `builtin.tgz!/usr/builtin/webman/libs/flotr/flotr.js`
- Version basis: not stated in image: webman/libs/flotr/flotr.js (Flotr with bundled bean.js)

### perfect-scrollbar @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `builtin.tgz!/usr/builtin/webman/libs/perfect-scrollbar.js`
- Version basis: not stated in image: webman/libs/perfect-scrollbar.js
