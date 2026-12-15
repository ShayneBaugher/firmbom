# Ground truth: zyxel-nas326

- Product: Zyxel NAS326 (Marvell Armada 380, ARMv7) firmware V5.21(AAZF.18)C0
- Layout: NAS326_V5.21(AAZF.18)C0.zip holds 521AAZF18C0.bin (scanned; plus release note and FOSS PDFs). 521AAZF18C0.bin = 'SIG' header with version 'V5.21(AAZF.18)', build 51288, model 'B303' and MD5 sums; zImage whose gzip payload at 0x68db (to 0x7345df) is the kernel with a built-in newc initramfs at 0x845958 of the decompressed kernel (223 files: busybox, glibc 2.20, util-linux, mtd-utils, mdadm, firmware tools); gzip at 0x73764a (to 0x3ba5b82) = 'sysdisk' ext2 image (6188 files: samba, apache, netatalk, python 2.7, cups, twonky, web UI); then pre-/post-install shell scripts. Paths: 'kernel' = decompressed kernel, 'initramfs!/<path>' = cpio member, 'sysdisk!/<path>' = ext2 file. Web UI folders are literally named 'desktop,' and 'playzone,' in the ext2 image.

Summary: 153 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### zyxel-nas326-firmware @ 5.21(AAZF.18)C0  (vendor, image, confidence high)
- Files: `521AAZF18C0.bin`, `initramfs!/bin/zyfw_downloader`, `sysdisk!/usr/sbin/zylogd`, `sysdisk!/usr/lib/libzydb.so`, `sysdisk!/usr/local/apache/cgi-bin/weblogin.cgi`
- Version basis: image header 'V5.21(AAZF.18)' with build '51288' and model id 'B303' at 0x40..0x80; ZyXEL programs (zyfw_*, zylog*, zysync, zydar, libzy*, cgi-bin, web UI); 'C0' from the download name
- Also stated as: 5.21(AAZF.18), V5.21(AAZF.18)C0

### linux @ 3.10.39  (third-party, image, confidence high)
- Files: `kernel`, `sysdisk!/lib/modules/3.10.39`
- Version basis: decompressed zImage (gzip at 0x68db): 'Linux version 3.10.39 (...) (gcc version 4.8.5 20150209 (prerelease) (crosstool-NG 1.21.0) ) #1 Thu Jun 6 16:47:41 CST 2024'; modules under lib/modules/3.10.39

### busybox @ 1.19.4  (third-party, executable, confidence high)
- Files: `initramfs!/bin/busybox`
- Version basis: 'BusyBox v1.19.4', 'udhcp 1.19.4'

### glibc @ 2.20  (third-party, dynamic, confidence high)
- Files: `initramfs!/lib/libc-2.20-2014.11.so`, `initramfs!/lib/ld-2.20-2014.11.so`, `initramfs!/lib/libm-2.20-2014.11.so`, `sysdisk!/usr/lib/libpthread-2.20-2014.11.so`
- Version basis: libc-2.20-2014.11.so 'release version 2.20' (Linaro glibc 2.20-2014.11)
- Also stated as: 2.20-2014.11

### gcc @ 4.8.5  (third-party, dynamic, confidence medium)
- Files: `initramfs!/lib/libstdc++.so.6.0.19`, `initramfs!/lib/libgcc_s.so.1`
- Version basis: libstdc++.so.6.0.19, 'GCC: (crosstool-NG 1.21.0) 4.8.5'

### util-linux @ 2.25.2  (third-party, dynamic, confidence high)
- Files: `initramfs!/bin/mount`, `initramfs!/bin/fdisk`, `initramfs!/sbin/blkid`, `initramfs!/lib/libblkid.so.1.1.0`, `initramfs!/lib/libmount.so.1.1.0`, `initramfs!/lib/libuuid.so.1.3.0`, `initramfs!/lib/libsmartcols.so.1.1.0`, `sysdisk!/usr/sbin/fallocate`
- Version basis: 'util-linux-2.25.2' (libblkid, libmount, fdisk, blkid), 'util-linux 2.25.2' (fallocate)

### mtd-utils @ 1.5.1  (third-party, dynamic, confidence high)
- Files: `initramfs!/sbin/ubiformat`, `initramfs!/sbin/ubinize`, `initramfs!/sbin/nanddump`, `initramfs!/sbin/nandwrite`, `initramfs!/sbin/flash_erase`, `sysdisk!/usr/lib/libmtd.so`
- Version basis: 'ubiformat version 1.5.1', 'ubiattach version 1.5.1', 'version 1.5.1' (flash_erase)

### mdadm @ 3.2.6  (third-party, executable, confidence high)
- Files: `initramfs!/sbin/mdadm`
- Version basis: 'mdadm - v3.2.6 - 25th October 2012'

### iproute2 @ 3.18.0  (third-party, executable, confidence medium)
- Files: `initramfs!/bin/ip`
- Version basis: 'ip utility, iproute2-ss%s' with snapshot '141224' = iproute2 v3.18.0 (2014-12-24)
- Also stated as: ss141224

### ethtool @ 3.15  (third-party, executable, confidence high)
- Files: `initramfs!/sbin/ethtool`
- Version basis: 'ethtool version 3.15'

### dhcpcd @ 1.3.22  (third-party, executable, confidence medium)
- Files: `initramfs!/sbin/dhcpcd`
- Version basis: '1.3.22' in dhcpcd (old dhcpcd 1.3.22-pl4 line)

### quota-tools @ 4.01  (third-party, executable, confidence medium)
- Files: `initramfs!/sbin/quotacheck`, `initramfs!/sbin/quotaon`, `initramfs!/sbin/repquota`
- Version basis: '4.01' next to 'quota' strings in quotacheck

### i2c-tools @ 3.1.1  (third-party, executable, confidence medium)
- Files: `initramfs!/sbin/i2cdetect`, `initramfs!/sbin/i2cget`, `initramfs!/sbin/i2cset`
- Version basis: '3.1.1' (i2cdetect)

### dpkg @ 1.15.8  (third-party, executable, confidence medium)
- Files: `initramfs!/sbin/start-stop-daemon`
- Version basis: start-stop-daemon from dpkg: '1.15.8'

### u-boot-tools @ not stated in image  (third-party, executable, confidence medium)
- Files: `initramfs!/firmware/sbin/fw_printenv`
- Version basis: fw_printenv / U-Boot environment tool strings; version not stated

### libcap @ 2.24  (third-party, dynamic, confidence high)
- Files: `initramfs!/lib/libcap.so.2.24`
- Version basis: libcap.so.2.24

### libbsd @ 0.6.0  (third-party, dynamic, confidence medium)
- Files: `initramfs!/lib/libbsd.so.0.6.0`
- Version basis: libbsd.so.0.6.0, symbol versions LIBBSD_0.0..0.4

### samba @ 4.1.7  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/sbin/smbd`, `sysdisk!/usr/sbin/nmbd`, `sysdisk!/usr/bin/smbpasswd`, `sysdisk!/usr/bin/smbstatus`, `sysdisk!/usr/lib/libsmbd_base.so`, `sysdisk!/usr/lib/libsmbclient.so.0.2.1`, `sysdisk!/usr/lib/libwbclient.so.0.11`, `sysdisk!/lib/security/pam_smbpass.so`, `sysdisk!/usr/sbin/mount.cifs`
- Version basis: '4.1.7' in smbd and libsmbd_base.so; symbol versions 'SAMBA_4.1.7' throughout; bundled Heimdal libs (libkrb5-samba4, libgssapi-samba4, libhx509-samba4 ...)

### talloc @ 2.0.8  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libtalloc.so.2.0.8`, `sysdisk!/usr/lib/python2.7/site-packages/talloc.so`
- Version basis: libtalloc.so.2.0.8 (TALLOC_2.0.2..2.0.7 symbol versions)

### tdb @ 1.2.12  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libtdb.so.1.2.12`, `initramfs!/bin/tdbbackup`
- Version basis: libtdb.so.1.2.12 (TDB_1.2.1..)

### tevent @ 0.9.18  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libtevent.so.0.9.18`
- Version basis: libtevent.so.0.9.18

### ldb @ 1.1.16  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libldb.so.1.1.16`
- Version basis: libldb.so.1.1.16 (LDB_0.9.10..1.1.16 symbol versions)

### heimdal @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libkrb5-samba4.so.26.0.0`, `sysdisk!/usr/lib/libgssapi-samba4.so.2.0.0`, `sysdisk!/usr/lib/libhx509-samba4.so.5.0.0`, `sysdisk!/usr/lib/libasn1-samba4.so.8.0.0`, `sysdisk!/usr/lib/libroken-samba4.so.19.0.1`
- Version basis: Samba-bundled Heimdal: HEIMDAL_KRB5_2.0, HEIMDAL_GSS_2.0, HEIMDAL_X509_1.2 symbol versions; release not stated

### openssl @ 1.0.2h  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libcrypto.so.1.0.0`, `sysdisk!/usr/lib/libssl.so.1.0.0`, `sysdisk!/usr/bin/openssl`
- Version basis: 'OpenSSL 1.0.2h' (libcrypto, libssl, stunnel)

### openssh @ 6.7p1  (third-party, executable, confidence high)
- Files: `sysdisk!/sbin/ssh`, `sysdisk!/sbin/sshd`, `sysdisk!/sbin/ssh-keygen`, `sysdisk!/sbin/sftp-server`
- Version basis: 'OpenSSH_6.7p1'

### curl @ 7.40.0  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/bin/curl`, `sysdisk!/usr/lib/libcurl.so.4.3.0`
- Version basis: 'curl 7.40.0', 'libcurl/7.40.0'

### zlib @ 1.2.8  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libz.so.1.2.8`, `sysdisk!/usr/bin/zysync`
- Version basis: libz.so.1.2.8; zysync carries its own 'deflate 1.2.3' / 'inflate 1.2.3' copy
- Also stated as: 1.2.3

### rsync @ 3.0.0  (third-party, static-embedded, confidence medium)
- Files: `sysdisk!/usr/bin/zysync`, `sysdisk!/usr/local/bin/zysync`
- Version basis: ZyXEL zysync is built from rsync: 'rsync v3.0.0'

### apache @ 2.2.27  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/sbin/httpd`, `sysdisk!/sbin/DAV_httpd`, `sysdisk!/usr/local/apache/modules/mod_proxy_http.so`, `sysdisk!/usr/local/apache/modules/mod_rewrite.so`
- Version basis: 'Apache/2.2.27'

### apr @ 1.5.1  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libapr-1.so.0.5.1`
- Version basis: libapr-1.so.0.5.1

### apr-util @ 1.5.4  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libaprutil-1.so.0.5.4`, `sysdisk!/usr/lib/apr_dbm_db-1.so`
- Version basis: libaprutil-1.so.0.5.4

### mod_wsgi @ 4.2.5  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/local/apache/modules/mod_wsgi.so`
- Version basis: '4.2.5' in mod_wsgi.so

### mod_authnz_external @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/local/apache/modules/mod_authnz_external.so`
- Version basis: module name; version not stated

### pwauth @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/sbin/pwauth`
- Version basis: pwauth (authenticator for mod_authnz_external); version not stated

### berkeley-db @ 6.1.23  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libdb-6.1.so`, `sysdisk!/usr/lib/libdb_cxx-6.1.so`
- Version basis: 'DB 6.1.23', 'library version 12.1.6.1.23'

### openldap @ 2.4.40  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libldap-2.4.so.2.10.3`, `sysdisk!/usr/lib/liblber-2.4.so.2.10.3`
- Version basis: 'openldap-2.4.40'

### netatalk @ 3.1.13  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/sbin/netatalk`, `sysdisk!/usr/sbin/afpd`, `sysdisk!/usr/sbin/cnid_dbd`, `sysdisk!/usr/sbin/cnid_metad`, `sysdisk!/usr/lib/libatalk.so.18.0.0`
- Version basis: 'netatalk-3.1.13'

### avahi @ 0.6.31  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/sbin/avahi-daemon`, `sysdisk!/usr/lib/libavahi-core.so.7.0.2`, `sysdisk!/usr/lib/libavahi-common.so.3.5.3`
- Version basis: 'avahi-0.6.31'

### libdaemon @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libdaemon.so.0.5.0`
- Version basis: libdaemon.so.0.5.0; release not stated

### cups @ 1.1.23  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/cups/filter/texttops`, `sysdisk!/usr/lib/cups/cgi-bin/admin.cgi`, `sysdisk!/usr/lib/libcups.so.2`, `sysdisk!/usr/lib/libcupsimage.so.2`, `sysdisk!/usr/bin/lp`, `sysdisk!/usr/bin/lpstat`
- Version basis: 'CUPS v1.1.23'

### xpdf @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/cups/filter/pdftops`
- Version basis: CUPS pdftops built on Xpdf: 'Xpdf 0.9x'

### python @ 2.7.9  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libpython2.7.so.1.0`, `sysdisk!/usr/lib/python2.7`
- Version basis: '2.7.9' in libpython2.7.so.1.0

### perl @ 5.20.1  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/bin/bk_perl`
- Version basis: 'perl5/5.20.1', 'site_perl/5.20.1'

### imagemagick @ 6.9.0  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libMagickCore-6.Q16.so.2.0.0`, `sysdisk!/usr/lib/libMagickWand-6.Q16.so.2.0.0`, `sysdisk!/usr/local/dmsf/binary/cgi-bin/convert`
- Version basis: 'imagemagick-6.9.0'

### libjpeg @ 9a  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libjpeg.so.9.1.0`
- Version basis: '9a  19-Jan-2014'
- Also stated as: 9.1.0

### libpng @ 1.4.16  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libpng14.so.14.16.0`
- Version basis: 'libpng version 1.4.16'

### libtiff @ 4.0.3  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libtiff.so.5.2.0`
- Version basis: 'LIBTIFF, Version 4.0.3'

### freetype @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libfreetype.so.6.11.4`
- Version basis: libfreetype.so.6.11.4, 'FreeType'; release not stated

### libexif @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libexif.so.12.3.3`
- Version basis: libexif.so.12.3.3; release not stated

### libid3tag @ 0.15.1  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libid3tag.so.0.3.0`
- Version basis: 'Library 0.15.1' (libid3tag 0.15.1b)
- Also stated as: 0.15.1b

### libxml2 @ 2.9.2  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libxml2.so.2.9.2`, `sysdisk!/usr/lib/python2.7/site-packages/libxml2mod.so`
- Version basis: libxml2.so.2.9.2

### libxslt @ 1.1.28  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libxslt.so.1.1.28`, `sysdisk!/usr/lib/libexslt.so.0.8.17`, `sysdisk!/usr/lib/python2.7/site-packages/libxsltmod.so`
- Version basis: 'libxslt-1.1.28'

### expat @ 2.1.0  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libexpat.so.1.6.0`
- Version basis: 'expat_2.1.0'

### glib @ 2.42.0  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libglib-2.0.so.0.4200.0`, `sysdisk!/usr/lib/libgio-2.0.so.0.4200.0`, `sysdisk!/usr/lib/libgobject-2.0.so.0.4200.0`
- Version basis: 'libglib2-2.42.0'

### libffi @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libffi.so.6.0.2`
- Version basis: libffi.so.6.0.2; release not stated

### pcre @ 8.36  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libpcre.so.1.2.4`, `sysdisk!/usr/lib/libpcreposix.so.0.0.3`
- Version basis: '8.36 2014-09-26'

### gnutls @ 3.3.12  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libgnutls.so.28.41.4`, `sysdisk!/usr/lib/libgnutls-openssl.so.27.0.2`, `sysdisk!/usr/lib/libgnutlsxx.so.28.1.0`
- Version basis: 'gnutls-3.3.12'

### nettle @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libnettle.so.4.7`, `sysdisk!/usr/lib/libhogweed.so.2.5`
- Version basis: libnettle.so.4.7 / libhogweed.so.2.5 (nettle 2.7 ABI); release not stated

### gmp @ 6.0.0  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libgmp.so.10.2.0`
- Version basis: '6.0.0' in libgmp.so.10.2.0

### libgcrypt @ 1.6.3  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libgcrypt.so.20.0.3`
- Version basis: 'Libgcrypt 1.6.3'

### libgpg-error @ 1.12  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libgpg-error.so.0.10.0`
- Version basis: 'Libgpg-error 1.12'

### sqlite @ 3.8.4.3  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libsqlite3.so.0.8.6`, `sysdisk!/usr/sbin/sqlite3`
- Version basis: '3.8.4.3' and source id '2014-04-03 16:53:12 a611fa96c4a848614efe...'

### mysql @ 5.1.73  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libmysqlclient.so.16.0.0`, `sysdisk!/usr/lib/libmysqlclient_r.so.16.0.0`
- Version basis: '5.1.73' in libmysqlclient.so.16

### gdbm @ 1.11  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libgdbm.so.4.0.0`
- Version basis: 'GDBM version 1.11'

### ncurses @ 5.9  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libncurses.so.5.9`, `sysdisk!/usr/lib/libform.so.5.9`, `sysdisk!/usr/lib/libmenu.so.5.9`, `sysdisk!/usr/lib/libpanel.so.5.9`
- Version basis: 'ncurses 5.9.20110404'
- Also stated as: 5.9.20110404

### readline @ 6.3  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libreadline.so.6.3`, `sysdisk!/usr/lib/libhistory.so.6.3`
- Version basis: libreadline.so.6.3

### popt @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libpopt.so.0.0.0`
- Version basis: libpopt.so.0.0.0; release not stated

### linux-pam @ 1.1.8  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libpam.so.0.83.1`, `sysdisk!/usr/lib/libpam_misc.so.0.82.0`, `sysdisk!/lib/security/pam_nologin.so`
- Version basis: 'Linux-PAM-1.1.8'

### e2fsprogs @ 1.42.12  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libext2fs.so.2.4`, `sysdisk!/usr/lib/libe2p.so.2.3`, `sysdisk!/usr/lib/libcom_err.so.2.1`, `sysdisk!/usr/sbin/e2fsck`, `sysdisk!/usr/sbin/mke2fs`, `sysdisk!/usr/sbin/resize2fs`, `sysdisk!/usr/sbin/tune2fs`, `sysdisk!/usr/sbin/dumpe2fs`, `sysdisk!/usr/sbin/badblocks`
- Version basis: 'Library version 1.42.12' (libext2fs), '1.42.12' (resize2fs)

### dosfstools @ 3.0.26  (third-party, executable, confidence high)
- Files: `sysdisk!/sbin/fsck.fat`, `sysdisk!/sbin/mkfs.fat`
- Version basis: 'fsck.fat 3.0.26', 'mkfs.fat 3.0.26'

### exfat @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/sbin/exfatfsck`, `sysdisk!/sbin/mkexfatfs`, `sysdisk!/sbin/mount.exfat-fuse`
- Version basis: fuse-exfat/exfat-utils: 'exfatfsck %u.%u.%u', 'exFAT file system is not found'; version numbers formatted at run time

### hfsprogs @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/sbin/fsck.hfs`
- Version basis: 'fsck_hfs' (Apple diskdev_cmds port); version not stated

### mtools @ 4.0.18  (third-party, executable, confidence high)
- Files: `sysdisk!/sbin/mtools`
- Version basis: '4.0.18' (mtools multi-call binary)

### fuse @ 2.9.3  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libfuse.so.2.9.3`, `sysdisk!/usr/lib/libulockmgr.so.1.0.1`, `sysdisk!/usr/bin/fusermount`
- Version basis: libfuse.so.2.9.3 (FUSE_2.2..2.9 symbol versions)

### lvm2 @ 2.02.113  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/sbin/lvm`, `sysdisk!/usr/sbin/dmsetup`, `sysdisk!/usr/lib/libdevmapper.so.1.02`, `sysdisk!/usr/lib/libdevmapper-event.so.1.02`
- Version basis: '2.02.113' (lvm), '1.02.92' (libdevmapper)
- Also stated as: 1.02.92

### parted @ 3.1  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/bin/parted`, `sysdisk!/usr/lib/libparted.so.2.0.0`
- Version basis: 'parted-3.1', 'Parted 3.1'

### elfutils @ 0.161  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libelf-0.161.so`
- Version basis: libelf-0.161.so

### binutils @ 2.24.0  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libbfd-2.24.0.20141017.so`
- Version basis: 'binutils-linaro-2.24.0-2014.11', libbfd-2.24.0.20141017
- Also stated as: 2.24

### libtirpc @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libtirpc.so.1.0.10`
- Version basis: libtirpc.so.1.0.10; release not stated

### libaio @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libaio.so.1.0.1`
- Version basis: libaio.so.1.0.1; release not stated

### attr @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libattr.so.1.1.0`
- Version basis: libattr.so.1.1.0 (ATTR_1.0..1.2); release not stated

### procps-ng @ 3.3.10  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libprocps.so.4.0.0`, `sysdisk!/usr/sbin/pgrep`
- Version basis: 'procps-ng version 3.3.10'

### sg3_utils @ 1.40  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libsgutils2.so.2.0.0`, `sysdisk!/bin/sg_map`
- Version basis: 'sg3_utils-1.40'

### smartmontools @ 6.3  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/sbin/smartctl`, `sysdisk!/usr/sbin/smartd`
- Version basis: '%s 6.3 2014-07-26 r3976 [%s] (local build)'

### shadow @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/sbin/groupadd`, `sysdisk!/usr/sbin/usermod`, `sysdisk!/usr/sbin/groupmod`, `sysdisk!/usr/sbin/groupdel`
- Version basis: shadow utilities (groupadd, usermod ...); version not stated

### ppp @ 2.4.7  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/sbin/pppd`
- Version basis: 'pppd/2.4.7'

### rp-pppoe @ 3.11  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/sbin/pppoe`
- Version basis: 'Roaring Penguin', '3.11'

### lsof @ 4.88  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/sbin/lsof`
- Version basis: '4.88' with 'revision: %s'

### msmtp @ 1.6.2  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/sbin/msmtp`
- Version basis: '1.6.2' (msmtp)

### syslog-ng @ 2.0.10  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/sbin/syslog-ng`
- Version basis: 'syslog-ng 2.0.10'

### eventlog @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libevtlog.so.0.0.0`
- Version basis: libevtlog (syslog-ng eventlog library); release not stated

### stunnel @ 5.02  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/bin/stunnel`
- Version basis: 'stunnel 5.02'

### pure-ftpd @ 1.0.45  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/local/sbin/pure-ftpd`, `sysdisk!/usr/local/sbin/pure-ftpwho`
- Version basis: 'pure-ftpd v1.0.45'

### miniupnpc @ 1.9  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/local/upnp/miniupnpc`
- Version basis: 'MiniUPnPc/1.9'

### libupnp @ 1.6.21  (third-party, static-embedded, confidence medium)
- Files: `sysdisk!/usr/local/upnp/upnpigdctrl`
- Version basis: 'devices/1.6.21' (Portable SDK for UPnP devices/1.6.21) in upnpigdctrl

### inadyn @ 1.99.9  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/sbin/inadyn`
- Version basis: 'Inadyn version 1.99.9'

### ez-ipupdate @ 3.0.10  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/sbin/ez-ipupdate`
- Version basis: '3.0.10' in ez-ipupdate

### ntp @ 4.1.2  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/sbin/ntpdate`
- Version basis: 'ntpdate 4.1.2@1.892'

### apcupsd @ 3.14.13  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/sbin/apcupsd`, `sysdisk!/usr/sbin/apcaccess`
- Version basis: 'apcupsd 3.14.13'

### firefly-media-server @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/local/sbin/mt-daapd`, `sysdisk!/usr/local/lib/mt-daapd/plugins/rsp.so`
- Version basis: 'Firefly Media Server: Version %s' (mt-daapd); version not stated

### p7zip @ 9.38.1  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/local/lib/p7zip/7z`, `sysdisk!/usr/local/lib/p7zip/7z.so`
- Version basis: 'Version 9.38.1'
- Also stated as: 9.38

### libtorrent-rasterbar @ 0.15.10  (third-party, static-embedded, confidence medium)
- Files: `sysdisk!/usr/sbin/dservice`
- Version basis: 'libtorrent/0.15.10.0' (ZyXEL download service)
- Also stated as: 0.15.10.0

### boost @ 1.65.0  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/libboost_regex.so.1.65.0`, `sysdisk!/usr/lib/libboost_system.so.1.65.0`, `sysdisk!/usr/lib/libboost_thread.so.1.65.0`, `sysdisk!/usr/lib/libboost_regex.so.1.47.0`, `sysdisk!/usr/lib/libboost_system.so.1.47.0`
- Version basis: libboost_*.so.1.65.0 (17 libraries) and an older set libboost_*.so.1.47.0 (6 libraries)
- Also stated as: 1.47.0

### json-c @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libjson-c.so.2.0.1`
- Version basis: libjson-c.so.2.0.1; release not stated

### libjson @ 7.6.1  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libjson.so.7.6.1`
- Version basis: libjson.so.7.6.1 with 'JSONNode' (C++ libjson)

### yajl @ 2.0.4  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libyajl.so.2.0.4`
- Version basis: libyajl.so.2.0.4

### libchardet @ 1.0.4  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libchardet.so.1.0.0`
- Version basis: '1.0.4' in libchardet

### ipkg @ 0.99.163  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libipkg.so.0.0.0`
- Version basis: '0.99.163' in libipkg

### gcgi @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libgcgi.so.0.0.0`
- Version basis: libgcgi; release not stated

### libevent @ 2.0  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libevent-2.0.so.5.1.10`, `sysdisk!/usr/lib/libevent_core-2.0.so.5.1.10`, `sysdisk!/usr/lib/libevent_openssl-2.0.so.5.1.10`
- Version basis: libevent-2.0.so.5.1.10 (2.0.x branch; release not stated)

### dar @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/libdar.so.4`
- Version basis: libdar.so.4 ('dar-catalog-1.0'); release not stated

### hd-idle @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/sbin/hd-idle`
- Version basis: 'hd-idle'; version not stated

### quotatool @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/sbin/quotatool`
- Version basis: 'quotatool'; version not stated

### ifenslave @ 1.1  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/sbin/ifenslave`
- Version basis: 'ifenslave.c' 'v1.1'

### lld2d @ 1.2  (third-party, executable, confidence medium)
- Files: `sysdisk!/bin/lld2d`
- Version basis: Microsoft LLTD responder 'RELEASE 1.2'

### targetcli @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/targetcli`, `sysdisk!/usr/lib/python2.7/site-packages/rtslib`, `sysdisk!/usr/lib/python2.7/site-packages/configshell`, `sysdisk!/sbin/targetcli`
- Version basis: python packages targetcli / rtslib / configshell ('2.0'); release not stated

### cherrypy @ 3.2.4  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/cherrypy`
- Version basis: '3.2.4' in cherrypy/__init__.pyc

### eyed3 @ 0.6.18  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/eyeD3`
- Version basis: '0.6.18' in eyeD3/__init__.pyc

### fallocate @ 1.4.0  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/fallocate`
- Version basis: '1.4.0' (python fallocate)

### flickrapi @ 1.1  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/flickrapi`
- Version basis: '1.1' in flickrapi/__init__.pyc

### google-api-python-client @ 1.5.3  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/googleapiclient`, `sysdisk!/usr/lib/python2.7/site-packages/apiclient`
- Version basis: '1.5.3' in googleapiclient/__init__.pyc

### httplib2 @ 0.9.2  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/httplib2`
- Version basis: '0.9.2' in httplib2/__init__.pyc

### imdbpy @ 5.0  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/imdb`
- Version basis: '5.0' in imdb/__init__.pyc

### mechanize @ 0.2.5  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/mechanize`
- Version basis: '0.2.5' (mechanize/_version.pyc)

### oauth2client @ 3.0.0  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/oauth2client`
- Version basis: '3.0.0' in oauth2client/__init__.pyc

### pyopenssl @ 0.13.1  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/OpenSSL`
- Version basis: '0.13.1' in OpenSSL/version.pyc

### psutil @ 2.1.3  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/psutil`, `sysdisk!/usr/lib/python2.7/site-packages/_psutil_linux.so`
- Version basis: '2.1.3' in psutil/__init__.pyc

### requests @ 2.4.3  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/requests`
- Version basis: '2.4.3' in requests/__init__.pyc

### requests-unixsocket @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/requests_unixsocket`
- Version basis: package directory; version not stated

### uritemplate @ 3.0.0  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/uritemplate`
- Version basis: '3.0.0' in uritemplate/__init__.pyc

### six @ 1.9.0  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/six.pyc`
- Version basis: '1.9.0' in six.pyc

### pyparsing @ 2.0.3  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/pyparsing.pyc`
- Version basis: '2.0.3' in pyparsing.pyc

### prettytable @ 0.7.2  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/prettytable.pyc`
- Version basis: '0.7.2' in prettytable.pyc

### ipaddr @ 2.1.11  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/ipaddr.pyc`
- Version basis: '2.1.11' in ipaddr.pyc

### netifaces @ 0.10.4  (third-party, dynamic, confidence high)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/netifaces.so`
- Version basis: '0.10.4' in netifaces.so

### configobj @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/configobj.pyc`, `sysdisk!/usr/lib/python2.7/site-packages/validate.pyc`
- Version basis: configobj.pyc and validate.pyc ('1.0.1' is validate's own version)

### pycurl @ not stated in image  (third-party, dynamic, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/pycurl.so`
- Version basis: pycurl.so; version not stated

### pyinotify @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/pyinotify.pyc`
- Version basis: pyinotify.pyc; version not stated

### lxml @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/lxml`
- Version basis: lxml package (etree.so, objectify.so); version not stated

### mutagen @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/mutagen`
- Version basis: mutagen package; version not stated

### nose @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/nose`
- Version basis: nose package; version not stated

### oauth @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/oauth`
- Version basis: python oauth package; version not stated

### poster @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/poster`
- Version basis: poster package; version not stated

### setuptools @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/lib/python2.7/site-packages/pkg_resources.pyc`, `sysdisk!/usr/lib/python2.7/site-packages/easy_install.pyc`
- Version basis: pkg_resources.pyc / easy_install.pyc; version not stated

### extjs @ 4.2.2.1144  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/local/apache/htdocs/desktop,/res/ext/ext-all.js`
- Version basis: 'Ext.setVersion("ext","4.2.2.1144")' in desktop,/res/ext/ext-all.js; playzone,/ext/ext-all.js is 'Ext JS Library 3.0.0'
- Also stated as: 3.0.0, 4.2.2

### sencha-touch @ 1.1.0  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/local/apache/htdocs/playzone,/mobile/sencha/sencha-touch.js`
- Version basis: sencha-touch.js 'version:"1.1.0"' (debug build header 'Sencha Touch 1.0')
- Also stated as: 1.0

### jquery @ 1.11.1  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/local/apache/htdocs/desktop,/res/jquery_api/lib/jquery.js`, `sysdisk!/usr/local/apache/htdocs/playzone,/ext/adapter/jQuery/jquery-1.3.2.min.js`, `sysdisk!/usr/local/dmsf/binary/resources/webbrowse/jquery-3.5.1.min.js`, `sysdisk!/usr/local/dmsf/binary/resources/webconfig/jquery-1.5.1.min.js`
- Version basis: 'jQuery JavaScript Library v1.11.1' (desktop UI); also jQuery v1.3.2, v3.5.1, v1.5.1 files and v1.7.2 inside webbeam/main.js
- Also stated as: 1.3.2, 3.5.1, 1.5.1, 1.7.2

### bootstrap @ 3.1.1  (third-party, executable, confidence high)
- Files: `sysdisk!/usr/local/apache/htdocs/desktop,/res/jquery_api/lib/demo/bootstrap.min.js`
- Version basis: 'v3.1.1 (http://getbootstrap.com)'

### entropizer @ 0.1.0  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/local/apache/htdocs/desktop,/res/jquery_api/dist/js/jquery-entropizer.js`, `sysdisk!/usr/local/apache/htdocs/desktop,/res/jquery_api/lib/entropizer.js`
- Version basis: 'jquery-entropizer - 0.1.0 | Copyright (c) 2014 Jonathan Rees'

### jquery-mousewheel @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/local/apache/htdocs/playzone,/ext/adapter/jQuery/jquery.mousewheel.js`
- Version basis: 'Copyright (c) 2009 Brandon Aaron'; version not stated

### jplayer @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/local/dmsf/binary/resources/webbrowse/jPlayer/jquery.jplayer.min.js`
- Version basis: 'Copyright (c) 2009 - 2013 Happyworm Ltd'; version not stated

### jquery-bbq @ 1.2.1  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/local/dmsf/binary/resources/webconfig/jquery.ba-bbq.min.js`
- Version basis: 'v1.2.1 - 2/17/2010 ... "Cowboy" Ben Alman'

### jquery-jsonp @ 2.3.1  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/local/dmsf/binary/resources/webbrowse/webbeam/main.js`
- Version basis: 'jquery-jsonp/jquery.jsonp-2.3.1' in webbeam/main.js

### swfobject @ not stated in image  (third-party, executable, confidence medium)
- Files: `sysdisk!/usr/local/apache/htdocs/playzone,/script/piclens.js`
- Version basis: 'Copyright 2007 Geoff Stearns, Michael Williams, and Bobby van der Sluis' (SWFObject) in piclens.js; version not stated

Proprietary third-party code is left out: Twonky Server 8.5.2 (usr/local/dmsf), Tuxera NTFS (lib/modules/tntfs.ko, mkntfs, ntfsck), Quadralay WebWorks help scripts.
Samba-bundled libraries (talloc, tdb, tevent, ldb, Heimdal) are listed separately because they ship as their own shared objects.
Python packages are .pyc only; versions come from version constants in their __init__/version modules.
