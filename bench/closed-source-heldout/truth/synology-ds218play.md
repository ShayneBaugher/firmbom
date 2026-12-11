# Ground truth: synology-ds218play

- Product: Synology DSM 6.2.4-25556 for DS218play (Realtek RTD1296, ARM64)
- Layout: DSM_DS218play_25556.pat = plain tar: VERSION, zImage (LZMA, Linux 4.4.59+), rd.bin (LZMA cpio initrd, BusyBox 1.16.1), hda1.tgz (really an xz tar: the 674 MB / 23,205-file root file system), uboot_DS218play.bin, packages/*.spk, synohdpack_img.txz, updater. Paths below are relative to the hda1.tgz root (/lib -> usr/lib).

Summary: 140 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### synology-dsm @ 6.2.4-25556  (vendor, image, confidence high)
- Files: `usr/syno`, `etc.defaults/synoinfo.conf`, `etc.defaults/synopackageslimit.conf`, `usr/bin/synodd`, `usr/lib/libesynoscheduler.so.6.2`, `usr/lib/libsyno-pam-login.so.6.2`, `usr/lib/libsynoOTP.so`, `usr/lib/libsynoaccesstoken.so.6.2`, `usr/lib/libsynoaccountdb.so.6`, `usr/lib/libsynoacl.so`, `usr/lib/libsynoactiveinsight.so.6`, `usr/lib/libsynoafp.so.6.2` (+214 more)
- Version basis: VERSION file: majorversion=6 minorversion=2 micro=4 buildnumber=25556 smallfixnumber=7, unique=synology_rtd1296_ds218play

### linux @ 4.4.59  (third-party, image, confidence high)
- Files: `zImage#lzma`
- Version basis: 'Linux version 4.4.59+ (root@build1) (gcc 4.9.4 ... crosstool-NG) #25556 SMP Tue May 2 17:14:51 CST' in the LZMA-decompressed zImage

### u-boot @ 2012.07  (third-party, image, confidence high)
- Files: `uboot_DS218play.bin`
- Version basis: 'U-Boot 2012.07-g4def94b (Jun 19 2017 - 18:51:14)' in uboot_DS218play.bin

### busybox @ 1.16.1  (third-party, program, confidence high)
- Files: `rd.bin#lzma-cpio/bin/busybox`
- Version basis: 'BusyBox v1.16.1 (2023-05-02 20:23:02 CST)' in the initrd (rd.bin: LZMA cpio)

### glibc @ 2.20  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libc-2.20-2014.11.so`, `usr/lib/ld-2.20-2014.11.so`, `usr/lib/libpthread-2.20-2014.11.so`, `usr/lib/libm-2.20-2014.11.so`
- Version basis: library file names lib*-2.20-2014.11.so; 'Compiled by GNU CC version 4.9.4 20150629' in libc

### gcc @ 4.9.4  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libstdc++.so.6.0.20`, `usr/lib/libgcc_s.so.1`
- Version basis: 'GCC: (crosstool-NG crosstool-ng-1.22.0-169-g87eb166) 4.9.4 20150629 (prerelease)' comment in libstdc++/libgcc_s

### openssl @ 1.0.2u  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libssl.so.1.0.0`, `usr/lib/libcrypto.so.1.0.0`, `usr/bin/openssl`
- Version basis: 'OpenSSL 1.0.2u-fips  20 Dec 2019'

### zlib @ 1.2.11  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libz.so.1.2.11`
- Version basis: ' deflate 1.2.11 Copyright 1995-2017 Jean-loup Gailly and Mark Adler' in libz.so.1.2.11 (also statically inside ImageMagick, ffmpeg, grpc, poppler, tiff, ...)

### bzip2 @ 1.0.8  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libbz2.so.1.0.8`, `usr/bin/bzip2`
- Version basis: '1.0.8, 13-Jul-2019' in libbz2.so.1.0.8

### xz @ 5.2.1  (third-party, shared-lib, confidence high)
- Files: `usr/lib/liblzma.so.5.2.1`, `usr/bin/xz`
- Version basis: 'xz (XZ Utils) 5.2.1' in usr/bin/xz; liblzma.so.5.2.1

### libpng @ 1.6.28  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libpng16.so.16.28.0`
- Version basis: 'libpng version 1.6.28 - January 5, 2017'

### libxml2 @ 2.9.4  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libxml2.so.2.9.4`
- Version basis: library file name libxml2.so.2.9.4 and symbol versions LIBXML2_2.9.*

### libxslt @ 1.1.28  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libxslt.so.1.1.28`, `usr/lib/libexslt.so.0.8.17`
- Version basis: library file name libxslt.so.1.1.28

### expat @ 2.2.1  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libexpat.so.1.6.3`
- Version basis: 'expat_2.2.1' in libexpat.so.1.6.3

### curl @ 7.54.0  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libcurl.so.4.4.0`, `usr/bin/curl`
- Version basis: 'libcurl/7.54.0', 'curl 7.54.0 (aarch64-unknown-linux-gnueabi)'

### libssh2 @ 1.9.0  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libssh2.so.1.0.1`
- Version basis: 'SSH-2.0-libssh2_1.9.0' in libssh2.so.1.0.1

### sqlite @ 3.10.2  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libsqlite3.so.0.8.6`, `usr/bin/sqlite3`
- Version basis: '3.10.2' version string in libsqlite3.so.0.8.6 and usr/bin/sqlite3

### pcre @ 8.41  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libpcre.so.1.2.9`, `usr/lib/libpcre16.so.0.2.9`, `usr/lib/libpcre32.so.0.0.9`, `usr/lib/libpcrecpp.so.0.0.1`, `usr/lib/libpcreposix.so.0.0.5`
- Version basis: '8.41 2017-07-05' in libpcre.so.1.2.9

### libevent @ 2.0.21  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libevent-2.0.so.5.1.9`, `usr/lib/libevent_openssl-2.0.so.5.1.9`
- Version basis: '2.0.21-stable' in libevent-2.0.so.5.1.9

### ncurses @ 5.9  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libncurses.so.5.9`, `usr/lib/libncursesw.so.5.9`, `usr/lib/libform.so.5.9`, `usr/lib/libmenu.so.5.9`, `usr/lib/libpanel.so.5.9`
- Version basis: 'ncurses 5.9.20110404'

### readline @ 6.3  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libreadline.so.6.3`, `usr/lib/libhistory.so.6.3`
- Version basis: library file names libreadline.so.6.3 / libhistory.so.6.3

### gnutls @ 3.3.26  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libgnutls.so.28.43.0`, `usr/lib/libgnutls-openssl.so.27.0.2`
- Version basis: 'Enabled GnuTLS 3.3.26 logging...'

### nettle @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libnettle.so.4.7`, `usr/lib/libhogweed.so.2.5`
- Version basis: libnettle.so.4.7 / libhogweed.so.2.5; release not stated

### gmp @ 6.0.0  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libgmp.so.10.2.0`
- Version basis: '6.0.0' version string in libgmp.so.10.2.0 (soname 10.2.0 = GMP 6.0.0)

### mpfr @ 3.1.3  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libmpfr.so.4.1.3`
- Version basis: '3.1.3' in libmpfr.so.4.1.3

### libgcrypt @ 1.6.6  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libgcrypt.so.20.0.6`
- Version basis: 'This is Libgcrypt 1.6.6 - The GNU Crypto Library'

### libgpg-error @ 1.19  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libgpg-error.so.0.15.0`
- Version basis: 'This is Libgpg-error 1.19 - An error code library'

### libassuan @ 2.2.1  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libassuan.so.0.5.1`
- Version basis: 'This is Libassuan 2.2.1 - The GnuPG IPC Library'

### libksba @ 1.3.3  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libksba.so.8.11.4`
- Version basis: '1.3.3' version string in libksba.so.8.11.4

### gnupg @ 2.0.30  (third-party, program, confidence high)
- Files: `usr/bin/gpg2`, `usr/bin/gpgv2`
- Version basis: 'gpg.conf-2.0.30' / '2.0.30' in usr/bin/gpg2

### dbus @ 1.6.8  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libdbus-1.so.3.7.2`, `usr/sbin/dbus-daemon`
- Version basis: 'libdbus 1.6.8' in libdbus-1.so.3.7.2 and dbus-daemon

### glib @ 2.40.0  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libglib-2.0.so.0.4000.0`, `usr/lib/libgobject-2.0.so.0.4000.0`, `usr/lib/libgio-2.0.so.0.4000.0`, `usr/lib/libgmodule-2.0.so.0.4000.0`, `usr/lib/libgthread-2.0.so.0.4000.0`
- Version basis: library file names lib*-2.0.so.0.4000.0 (GLib 2.40.0)

### python @ 2.7.18  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libpython2.7.so.1.0`, `usr/bin/python2.7`
- Version basis: '2.7.18' version string in libpython2.7.so.1.0

### php @ 5.6.11  (third-party, program, confidence high)
- Files: `usr/bin/php`
- Version basis: 'X-Powered-By: PHP/5.6.11' and '5.6.11' in usr/bin/php

### nginx @ 1.16.1  (third-party, program, confidence high)
- Files: `usr/bin/nginx`
- Version basis: 'nginx version: nginx/1.16.1'

### openssh @ 7.4p1  (third-party, program, confidence high)
- Files: `usr/bin/ssh`, `usr/bin/sshd`, `usr/bin/scp`, `usr/bin/sftp`, `usr/bin/ssh-keygen`
- Version basis: 'OpenSSH_7.4p1' in usr/bin/ssh and sshd

### sudo @ 1.9.5p2  (third-party, program, confidence high)
- Files: `usr/bin/sudo`, `usr/lib/sudoers.so`, `usr/lib/libsudo_util.so.0`
- Version basis: 'sudoers 1.9.5p2' in sudoers.so; '1.9.5p2' in usr/bin/sudo

### syslog-ng @ 3.7.3  (third-party, program, confidence high)
- Files: `usr/bin/syslog-ng`, `usr/lib/libsyslog-ng-3.7.so.0.0.0`
- Version basis: 'syslog-ng 3.7.3' in usr/bin/syslog-ng

### samba @ 4.4.16  (third-party, program, confidence high)
- Files: `usr/bin/smbd`, `usr/bin/nmbd`, `usr/bin/winbindd`, `usr/lib/libsmbconf.so.0`, `usr/lib/libsmbclient.so.0.2.3`, `usr/lib/libwbclient.so.0.12`
- Version basis: '4.4.16' / 'Samba' in libsmbconf.so.0; smbd 'Copyright Andrew Tridgell and the Samba Team 1992-2016'

### talloc @ 2.1.6  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libtalloc.so.2.1.6`, `usr/lib/libpytalloc-util.so.2.1.6`
- Version basis: library file name libtalloc.so.2.1.6

### tdb @ 1.3.8  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libtdb.so.1.3.8`
- Version basis: library file name libtdb.so.1.3.8

### tevent @ 0.9.28  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libtevent.so.0.9.28`, `usr/lib/libtevent-util.so.0.0.1`
- Version basis: library file name libtevent.so.0.9.28

### ldb @ 1.1.26  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libldb.so.1.1.26`, `usr/lib/libpyldb-util.so.1.1.26`
- Version basis: '1.1.26' in libldb.so.1.1.26

### netatalk @ 3.1.8  (third-party, program, confidence high)
- Files: `usr/bin/afpd`, `usr/bin/cnid_dbd`, `usr/bin/cnid_metad`, `usr/lib/libatalk.so.17.0.0`
- Version basis: '3.1.8' in afpd, cnid_dbd and libatalk.so.17.0.0

### avahi @ 0.6.31  (third-party, program, confidence high)
- Files: `usr/sbin/avahi-daemon`, `usr/lib/libavahi-client.so.3`, `usr/lib/libavahi-common.so.3`, `usr/lib/libavahi-core.so.7`
- Version basis: 'avahi 0.6.31' in avahi-daemon

### cups @ 2.0.3  (third-party, program, confidence high)
- Files: `usr/bin/cupsd`, `usr/lib/libcups.so.2`, `usr/lib/libcupsimage.so.2`, `usr/lib/libcupsmime.so.1`
- Version basis: 'CUPS v2.0.3' / 'CUPS/2.0.3' in cupsd and libcups.so.2

### cups-filters @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libcupsfilters.so.1.0.0`, `usr/lib/libfontembed.so.1.0.0`
- Version basis: libcupsfilters.so.1.0.0 / libfontembed.so.1.0.0; release not stated

### ffmpeg @ 2.7.7  (third-party, shared-lib, confidence high)
- Files: `usr/bin/ffmpeg`, `usr/lib/libavcodec.so.56`, `usr/lib/libavformat.so.56`, `usr/lib/libavutil.so.54`, `usr/lib/libavfilter.so.5`, `usr/lib/libavdevice.so.56`, `usr/lib/libswscale.so.3`, `usr/lib/libswresample.so.1`, `usr/lib/libpostproc.so.53`
- Version basis: 'FFmpeg version 2.7.7' / '%s version 2.7.7'

### lame @ 3.99.5  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libmp3lame.so.0.0.0`
- Version basis: '3.99.5' in libmp3lame.so.0.0.0

### imagemagick @ 6.9.10-27  (third-party, shared-lib, confidence high)
- Files: `usr/bin/convert`, `usr/bin/identify`, `usr/bin/compare`, `usr/bin/composite`, `usr/lib/libMagickCore-6.Q8.so.6.0.0`, `usr/lib/libMagickWand-6.Q8.so.6.0.0`
- Version basis: 'ImageMagick 6.9.10-27 Q8 aarch64 2023-05-02 https://imagemagick.org' in libMagickCore

### libtiff @ 4.1.0  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libtiff.so.5.5.0`
- Version basis: 'LIBTIFF, Version 4.1.0'

### libheif @ 1.4.0  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libheif.so.1.4.0`
- Version basis: '1.4.0' in libheif.so.1.4.0

### poppler @ 0.56.0  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libpoppler.so.67.0.0`, `usr/lib/libpoppler-cpp.so.0.3.0`
- Version basis: '0.56.0' and source path '//source/poppler-0.x/' in libpoppler

### qpdf @ 5.1.2  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libqpdf.so.13`
- Version basis: '5.1.2' version string in libqpdf.so.13

### libgit2 @ 0.23.4  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libgit2.so.0.23.4`
- Version basis: 'User-Agent: git/1.0 (libgit2 0.23.4)'

### libpcap @ 1.8.1  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libpcap.so.1`
- Version basis: 'libpcap version 1.8.1'

### tcpdump @ 4.9.0  (third-party, program, confidence medium)
- Files: `usr/sbin/tcpdump`
- Version basis: '4.9.0' and 'libpcap version 1.8.1' in usr/sbin/tcpdump

### ntp @ 4.2.8p11  (third-party, program, confidence high)
- Files: `usr/sbin/ntpd`, `usr/sbin/ntpdate`, `usr/sbin/ntpdc`
- Version basis: 'ntpd 4.2.8p11'

### rsync @ 3.0.9  (third-party, program, confidence medium)
- Files: `usr/bin/rsync`
- Version basis: '3.0.9' version string in usr/bin/rsync

### wget @ 1.19.1  (third-party, program, confidence medium)
- Files: `usr/bin/wget`
- Version basis: '1.19.1' version string in usr/bin/wget

### lftp @ 4.7.8  (third-party, program, confidence medium)
- Files: `usr/bin/lftp`, `usr/bin/lftpget`
- Version basis: '4.7.8' version string in usr/bin/lftp

### vim @ 7.4  (third-party, program, confidence high)
- Files: `usr/bin/vim`
- Version basis: 'VIM - Vi IMproved 7.4 (2013 Aug 10, compiled May  2 2023 20:22:53)'

### tar @ 1.28  (third-party, program, confidence high)
- Files: `usr/bin/tar`
- Version basis: 'tar (GNU tar) 1.28'

### gawk @ 4.1.3  (third-party, program, confidence high)
- Files: `usr/bin/gawk`
- Version basis: 'GNU Awk 4.1.3'

### grep @ 2.21  (third-party, program, confidence medium)
- Files: `usr/bin/grep`
- Version basis: '2.21' version string in usr/bin/grep

### sed @ 4.2.2  (third-party, program, confidence medium)
- Files: `usr/bin/sed`
- Version basis: '4.2.2' version string in usr/bin/sed

### findutils @ 4.4.2  (third-party, program, confidence medium)
- Files: `usr/bin/find`
- Version basis: '4.4.2' in usr/bin/find

### bash @ 4.3.48  (third-party, program, confidence high)
- Files: `usr/bin/bash`
- Version basis: '@(#)Bash version 4.3.48(1) release GNU'

### logrotate @ 3.8.7  (third-party, program, confidence high)
- Files: `usr/bin/logrotate`
- Version basis: 'logrotate 3.8.7 - Copyright (C) 1995-2001 Red Hat, Inc.'

### e2fsprogs @ 1.42.6  (third-party, program, confidence high)
- Files: `usr/sbin/e2fsck`, `usr/sbin/mke2fs`, `usr/lib/libext2fs.so.2.4`, `usr/lib/libe2p.so.2.3`, `usr/lib/libcom_err.so.2.1`, `usr/lib/libss.so.2.0`
- Version basis: 'EXT2FS Library version 1.42.6'; '1.42.6' in e2fsck/mke2fs

### postgresql @ 9.3.25  (third-party, program, confidence high)
- Files: `usr/bin/postgres`, `usr/bin/psql`, `usr/lib/libpq.so.5.6`
- Version basis: 'postgres (PostgreSQL) 9.3.25'

### dhcp @ 4.3.4  (third-party, program, confidence medium)
- Files: `usr/sbin/dhclient`
- Version basis: '4.3.4' in usr/sbin/dhclient (ISC dhclient)

### ppp @ 2.4.7  (third-party, program, confidence medium)
- Files: `usr/sbin/pppd`
- Version basis: '2.4.7' in usr/sbin/pppd

### p7zip @ 9.20  (third-party, program, confidence high)
- Files: `usr/bin/7z`, `usr/lib/lib7z.so`, `usr/lib/libp7zip.so`
- Version basis: 'p7zip Version 9.20'

### udev @ 204  (third-party, program, confidence medium)
- Files: `usr/bin/udevd`, `usr/bin/udevadm`
- Version basis: 'starting version 204' in udevd

### ntfs-3g @ 2016.2.22  (third-party, program, confidence medium)
- Files: `usr/bin/ntfs-3g`, `usr/lib/libntfs-3g.so.87`
- Version basis: '2016.2.22' in usr/bin/ntfs-3g

### net-snmp @ 5.7.3  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libnetsnmp.so.30`, `usr/lib/libnetsnmpagent.so.30`, `usr/lib/libnetsnmphelpers.so.30`, `usr/lib/libnetsnmpmibs.so.30`, `usr/bin/snmpd`
- Version basis: '5.7.3' in libnetsnmp.so.30; snmpd 'NET-SNMP version'

### c-ares @ 1.12.0  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libcares.so.2.2.0`
- Version basis: '1.12.0' in libcares.so.2.2.0

### cyrus-sasl @ 2.1.26  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libsasl2.so.3`
- Version basis: '2.1.26' in libsasl2.so.3

### libmcrypt @ 2.5.8  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libmcrypt.so.4`
- Version basis: '2.5.8' in libmcrypt.so.4

### libsodium @ 1.0.18  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libsodium.so.18.1.1`
- Version basis: '1.0.18' in libsodium.so.18.1.1

### grpc @ 1.19.1  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libgrpc.so.7.0.0`, `usr/lib/libgrpc++.so.1.19.1`, `usr/lib/libgrpc_unsecure.so.7.0.0`, `usr/lib/libgrpc++_unsecure.so.1.19.1`, `usr/lib/libgrpc++_reflection.so.1.19.1`, `usr/lib/libgpr.so.7.0.0`
- Version basis: library file names libgrpc++.so.1.19.1 and '1.19.1' string

### berkeley-db @ 5.1.25  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libdb-5.1.so`
- Version basis: 'Berkeley DB 5.1.25: (January 28, 2011)'

### libdbi @ 0.9.0  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libdbi.so.1.1.0`
- Version basis: 'libdbi v0.9.0'

### libupnp @ 1.6.21  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libupnp.so.6`, `usr/lib/libixml.so.2`, `usr/lib/libthreadutil.so.6`
- Version basis: 'Portable SDK for UPnP devices/1.6.21'

### nspr @ 4.8  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libnspr4.so`, `usr/lib/libplc4.so`, `usr/lib/libplds4.so`
- Version basis: 'NSPR 4.8 (debug)' header string in libnspr4.so

### boost @ 1.57.0  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libboost_regex.so.1.57.0`, `usr/lib/libboost_system.so.1.57.0`, `usr/lib/libboost_thread.so.1.57.0`, `usr/lib/libboost_filesystem.so.1.57.0`, `usr/lib/libboost_date_time.so.1.57.0`, `usr/lib/libboost_iostreams.so.1.57.0`, `usr/lib/libboost_program_options.so.1.57.0`, `usr/lib/libboost_serialization.so.1.57.0`
- Version basis: library file names libboost_*.so.1.57.0

### icu @ 56.1  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libicuuc.so.56.1`, `usr/lib/libicui18n.so.56.1`, `usr/lib/libicudata.so.56.1`, `usr/lib/libicuio.so.56.1`
- Version basis: library file names libicu*.so.56.1

### yaml-cpp @ 0.5.3  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libyaml-cpp.so.0.5.3`
- Version basis: library file name libyaml-cpp.so.0.5.3

### libqrencode @ 3.3.1  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libqrencode.so.3.3.1`
- Version basis: '3.3.1' in libqrencode.so.3.3.1

### geoip @ 1.6.9  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libGeoIP.so.1.6.9`
- Version basis: '1.6.9' in libGeoIP.so.1.6.9

### lucene++ @ 3.0.7  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/liblucene++.so.3.0.7`, `usr/lib/liblucene++-contrib.so.3.0.7`
- Version basis: library file name liblucene++.so.3.0.7

### msgpack-c @ 1.4.2  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libmsgpackc.so.2.0.0`
- Version basis: '1.4.2' in libmsgpackc.so.2.0.0

### fuse @ 2.9.4  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libfuse.so.2.9.4`, `usr/lib/libulockmgr.so.1.0.1`
- Version basis: library file name libfuse.so.2.9.4

### procps-ng @ 3.3.10  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libprocps.so.4.0.0`
- Version basis: 'procps-ng version 3.3.10'

### libmbedtls @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `rd.bin#lzma-cpio/usr/lib/libmbedtls.so.10`, `rd.bin#lzma-cpio/usr/lib/libmbedcrypto.so.0`, `rd.bin#lzma-cpio/usr/lib/libmbedx509.so.0`
- Version basis: initrd (rd.bin) libraries libmbedtls.so.10, libmbedcrypto.so.0, libmbedx509.so.0 (soname 10 = mbed TLS 2.x); release not stated

### jemalloc @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libjemalloc.so.2`
- Version basis: libjemalloc.so.2 present (shared library); no release string readable in the library

### snappy @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libsnappy.so.1.2.1`
- Version basis: libsnappy.so.1.2.1 present (shared library); no release string readable in the library

### protobuf @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libprotobuf.so.7.0.0`
- Version basis: libprotobuf.so.7.0.0 present (shared library); no release string readable in the library

### freetype @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libfreetype.so.6.11.4`
- Version basis: libfreetype.so.6.11.4 present (shared library); no release string readable in the library

### libjpeg @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libjpeg.so.8.0.2`
- Version basis: libjpeg.so.8.0.2 present (shared library); no release string readable in the library

### libwebp @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libwebp.so.7.0.4`
- Version basis: libwebp.so.7.0.4 present (shared library); no release string readable in the library

### libffi @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libffi.so.6.0.4`
- Version basis: libffi.so.6.0.4 present (shared library); no release string readable in the library

### libexif @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libexif.so.12.3.3`
- Version basis: libexif.so.12.3.3 present (shared library); no release string readable in the library

### exiv2 @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libexiv2.so.14.0.0`
- Version basis: libexiv2.so.14.0.0 present (shared library); no release string readable in the library

### openldap @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libldap-2.4.so.2.11.4`
- Version basis: libldap-2.4.so.2.11.4 present (shared library); no release string readable in the library

### krb5 @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libkrb5.so.3.3`
- Version basis: libkrb5.so.3.3 present (shared library); no release string readable in the library

### libnl @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libnl.so.2`
- Version basis: libnl.so.2 present (shared library); no release string readable in the library

### libusb @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libusb-0.1.so.4`
- Version basis: libusb-0.1.so.4 present (shared library); no release string readable in the library

### util-linux @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libblkid.so.1.1.0`
- Version basis: libblkid.so.1.1.0 present (shared library); no release string readable in the library

### linux-pam @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libpam.so.0.84.1`
- Version basis: libpam.so.0.84.1 present (shared library); no release string readable in the library

### libcap @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libcap.so.2.22`
- Version basis: libcap.so.2.22 present (shared library); no release string readable in the library

### libattr @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libattr.so.1.1.0`
- Version basis: libattr.so.1.1.0 present (shared library); no release string readable in the library

### sssd @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libsss_idmap.so.0.5.1`
- Version basis: libsss_idmap.so.0.5.1 present (shared library); no release string readable in the library

### libxapian @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libxapian.so.15.5.2`
- Version basis: libxapian.so.15.5.2 present (shared library); no release string readable in the library

### libical @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libical.so.0.48.0`
- Version basis: libical.so.0.48.0 present (shared library); no release string readable in the library

### libgsf @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libgsf-1.so.114.0.34`
- Version basis: libgsf-1.so.114.0.34 present (shared library); no release string readable in the library

### libjson-c @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libjson-c.so.2.0.1`
- Version basis: libjson-c.so.2.0.1 present (shared library); no release string readable in the library

### nss @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libnss3.so`
- Version basis: libnss3.so present (shared library); no release string readable in the library

### libtirpc @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libtirpc.so.1.0.10`
- Version basis: libtirpc.so.1.0.10 present (shared library); no release string readable in the library

### device-mapper @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libdevmapper.so.1.02`
- Version basis: libdevmapper.so.1.02 present (shared library); no release string readable in the library

### ipset @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libipset.so.3.5.0`
- Version basis: libipset.so.3.5.0 present (shared library); no release string readable in the library

### iptables @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libxtables.so.11.0.0`
- Version basis: libxtables.so.11.0.0 present (shared library); no release string readable in the library

### libmnl @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libmnl.so.0.1.0`
- Version basis: libmnl.so.0.1.0 present (shared library); no release string readable in the library

### libplist @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libplist.so.3.0.0`
- Version basis: libplist.so.3.0.0 present (shared library); no release string readable in the library

### libproxy @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libproxy.so.1.0.0`
- Version basis: libproxy.so.1.0.0 present (shared library); no release string readable in the library

### libnghttp2 @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libnghttp2.so.14.13.3`
- Version basis: libnghttp2.so.14.13.3 present (shared library); no release string readable in the library

### libgomp @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libgomp.so.1.0.0`
- Version basis: libgomp.so.1.0.0 present (shared library); no release string readable in the library

### libatomic_ops @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libatomic_ops.so.1.0.3`
- Version basis: libatomic_ops.so.1.0.3 present (shared library); no release string readable in the library

### libbluetooth @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libbluetooth.so.3.13.0`
- Version basis: libbluetooth.so.3.13.0 present (shared library); no release string readable in the library

### libaio @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libaio.so.1.0.1`
- Version basis: libaio.so.1.0.1 present (shared library); no release string readable in the library

### libkmod @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libkmod.so.2.2.6`
- Version basis: libkmod.so.2.2.6 present (shared library); no release string readable in the library

### libsepol-popt @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libpopt.so.0.0.0`
- Version basis: libpopt.so.0.0.0 present (shared library); no release string readable in the library

### libtag @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libtag.so.1`
- Version basis: libtag.so.1 present (shared library); no release string readable in the library

### libenca @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libenca.so.0.5.1`
- Version basis: libenca.so.0.5.1 present (shared library); no release string readable in the library

### libsysfs @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libsysfs.so.2.0.1`
- Version basis: libsysfs.so.2.0.1 present (shared library); no release string readable in the library

### libgdbm @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libgdbm.so.4.0.0`
- Version basis: libgdbm.so.4.0.0 present (shared library); no release string readable in the library

### libzxcvbn @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libzxcvbn.so.0.0.0`
- Version basis: libzxcvbn.so.0.0.0 present (shared library); no release string readable in the library

### opencore-amr @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libopencore-amrnb.so.0`
- Version basis: libopencore-amrnb.so.0 present (shared library); no release string readable in the library

### faac @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libfaac.so.0`
- Version basis: libfaac.so.0 present (shared library); no release string readable in the library

### libexempi @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libexempi.so.3.2.4`
- Version basis: libexempi.so.3.2.4 present (shared library); no release string readable in the library
