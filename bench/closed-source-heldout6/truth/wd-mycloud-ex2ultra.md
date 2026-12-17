# Ground truth: wd-mycloud-ex2ultra

- Product: Western Digital My Cloud EX2 Ultra NAS (Marvell Armada ARMv7), My Cloud OS 5 firmware 5.28.105
- Layout: WDMyCloudEX2Ultra_5.28.105_prod.bin (155985712 bytes) = WD "GrandTet" section table at 0x0: legacy uImage "Kernel" at 0x80 (0x2caf9c bytes, ARM Linux 4.14.22-armada-18.09.3 zImage with xz payload), legacy uImage "Ramdisk" at 0x2cb01c (gzip of a 56 MiB ext2 image: glibc 2.31, BusyBox 1.30.1, util-linux mount, mtd-utils, gdisk), squashfs 4.0 xz at 0x4f3084 (150777031 bytes, 6908 files and 931 symlinks, Debian 11 style user space under /, with /apache2, /mysql, /python39, /perl5, /web, /restsdk, /wd, /cgi, /driver). Kernel modules are in /driver.
- Scan target: dl/WDMyCloudEX2Ultra_5.28.105_prod.bin (the downloaded image itself).
- File paths are relative to the extracted squashfs root (x/rootfs); paths starting with ramfs/ are relative to x (ramdisk ext2 image extracted to x/ramfs); WDMyCloudEX2Ultra_5.28.105_prod.bin#0x80 is the raw kernel region.

Summary: 329 third-party components, 6 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### linux @ 4.14.22  (third-party, kernel, confidence high)
- Files: `WDMyCloudEX2Ultra_5.28.105_prod.bin#0x80`, `driver/async_memcpy.ko`, `driver/async_pq.ko`, `driver/async_raid6_recov.ko`, `driver/async_tx.ko`, `driver/async_xor.ko`, `driver/auth_rpcgss.ko`, `driver/bonding.ko`, `driver/bridge.ko`, `driver/br_netfilter.ko`, `driver/cifs.ko`, `driver/dm-bio-prison.ko`, `driver/dm-bufio.ko`, `driver/dm-crypt.ko`, `driver/dm-mod.ko`, `driver/dm-persistent-data.ko`, `driver/dm-snapshot.ko`, `driver/dm-thin-pool.ko`, `driver/fat.ko`, `driver/grace.ko`, `driver/hfs.ko`, `driver/ip6_tables.ko`, `driver/ip6_tunnel.ko`, `driver/ip6table_filter.ko`, `driver/ip_tables.ko`, `driver/ip_tunnel.ko`, `driver/ipt_MASQUERADE.ko`, `driver/iptable_filter.ko`, `driver/iptable_nat.ko`, `driver/ipv6.ko`, `driver/iscsi_target_mod.ko`, `driver/iscsi_tcp.ko`, `driver/isofs.ko`, `driver/libiscsi.ko`, `driver/libiscsi_tcp.ko`, `driver/linear.ko`, `driver/llc.ko`, `driver/lockd.ko`, `driver/msdos.ko`, `driver/nf_conntrack.ko`, `driver/nf_conntrack_ipv4.ko`, `driver/nf_conntrack_ipv6.ko`, `driver/nf_defrag_ipv4.ko`, `driver/nf_defrag_ipv6.ko`, `driver/nf_log_common.ko`, `driver/nf_log_ipv4.ko`, `driver/nf_log_ipv6.ko`, `driver/nf_nat.ko`, `driver/nf_nat_ipv4.ko`, `driver/nf_nat_masquerade_ipv4.ko`, `driver/nfs.ko`, `driver/nfs_acl.ko`, `driver/nfsd.ko`, `driver/nfsv2.ko`, `driver/nfsv3.ko`, `driver/nls_cp850.ko`, `driver/nls_iso8859-1.ko`, `driver/nls_iso8859-2.ko`, `driver/nls_utf8.ko`, `driver/oid_registry.ko`, `driver/raid0.ko`, `driver/raid1.ko`, `driver/raid10.ko`, `driver/raid456.ko`, `driver/raid6_pq.ko`, `driver/rpcsec_gss_krb5.ko`, `driver/scsi_transport_iscsi.ko`, `driver/sit.ko`, `driver/stp.ko`, `driver/sunrpc.ko`, `driver/target_core_file.ko`, `driver/target_core_mod.ko`, `driver/tun.ko`, `driver/tunnel4.ko`, `driver/tunnel6.ko`, `driver/udf.ko`, `driver/vfat.ko`, `driver/xfrm6_mode_beet.ko`, `driver/xfrm6_mode_transport.ko`, `driver/xfrm6_mode_tunnel.ko`, `driver/xor.ko`, `driver/xt_LOG.ko`, `driver/xt_addrtype.ko`, `driver/xt_conntrack.ko`, `driver/xt_limit.ko`, `driver/xt_nat.ko`, `driver/xt_recent.ko`, `driver/xt_state.ko`, `driver/xt_tcpudp.ko`, `driver/x_tables.ko`
- Version basis: kernel uImage at image.bin#0x80 holds an xz stream (at +0x5fc4 of the payload) that decompresses to a kernel with banner "Linux version 4.14.22-armada-18.09.3 (kman@kmachine) (gcc version 8.3.0 (Debian 8.3.0-2)) #1 SMP Thu Oct 27 08:25:39 UTC 2022"; in-tree modules carry vermagic=4.14.22-armada-18.09.3 SMP mod_unload ARMv7 p2v8 and intree=Y

### marvell-armada-sdk @ 18.09.3  (third-party, kernel, confidence medium)
- Files: `WDMyCloudEX2Ultra_5.28.105_prod.bin#0x80`, `driver/async_memcpy.ko`
- Version basis: kernel banner and module vermagic local version "armada-18.09.3" (Marvell Armada SDK release 18.09.3, "ga-18.09.3 Build-30"); proprietary BSP patch set on top of Linux 4.14.22

### cryptodev-linux @ 1.10  (third-party, kernel-module, confidence high)
- Files: `driver/cryptodev.ko`
- Version basis: module debug path /home/user/build/kernel/ext_kernel_modules/cryptodev-linux-1.10/cryptodev-linux-1.10/util.c; modinfo description CryptoDev driver, author Nikos Mavrogiannopoulos

### netatop @ 2.0  (third-party, kernel-module, confidence high)
- Files: `driver/netatop.ko`
- Version basis: modinfo version=2.0, description Per-task network statistics, author Gerlof Langeveld (companion kernel module of atop)

### exfat-linux @ 2.2.0-3arter97  (third-party, kernel-module, confidence high)
- Files: `driver/exfat.ko`
- Version basis: embedded source paths exfat-linux/exfat-linux.2.2.0-3arter97/super.c; modinfo author Samsung Electronics, description FAT/exFAT filesystem support (out-of-tree, not intree=Y)

### paragon-ufsd @ 9.7.3  (third-party, kernel-module, confidence high)
- Files: `driver/ufsd.ko`, `driver/jnl.ko`
- Version basis: ufsd.ko string "UFSD_HEAD lke_9.7.3_b141" and "4.14.22_2020-07-27_lke_9.7.3"; modinfo license "Commercial product", description Paragon ufsd driver; jnl.ko description Paragon jnl driver (proprietary NTFS/HFS+/exFAT driver)

### gcc-runtime @ 10.2.1  (third-party, shared-library, confidence high)
- Files: `lib/libstdc++.so.6.0.28`, `lib/libgcc_s.so.1`, `lib/libatomic.so.1.2.0`, `lib/libgomp.so.1.0.0`, `ramfs/lib/libgcc_s.so.1`
- Version basis: ELF .comment "GCC: (Debian 10.2.1-6) 10.2.1 20210110" in 653 binaries of the root file system; kernel modules were built with GCC (Debian 8.3.0-2) 8.3.0

### glibc @ 2.31  (third-party, shared-library, confidence high)
- Files: `ramfs/lib/libc-2.31.so`, `ramfs/lib/ld-2.31.so`, `ramfs/lib/libm-2.31.so`, `ramfs/lib/libpthread-2.31.so`, `ramfs/lib/libdl-2.31.so`, `ramfs/lib/librt-2.31.so`, `ramfs/lib/libresolv-2.31.so`, `ramfs/lib/libnss_compat-2.31.so`, `ramfs/lib/libnss_dns-2.31.so`, `ramfs/lib/libnss_files-2.31.so`, `ramfs/lib/libnss_hesiod-2.31.so`, `ramfs/lib/libutil-2.31.so`, `ramfs/lib/libanl-2.31.so`, `ramfs/lib/libnsl-2.31.so`, `usr/sbin/ldconfig`, `usr/bin/getconf`, `usr/bin/getent`, `usr/sbin/localedef`, `usr/sbin/locale`
- Version basis: ramdisk lib/libc-2.31.so banner "GNU C Library (Debian GLIBC 2.31-13+deb11u6) stable release version 2.31"; library file names carry 2.31

### busybox @ 1.30.1  (third-party, executable, confidence high)
- Files: `ramfs/bin/busybox`
- Version basis: ramdisk bin/busybox banner "BusyBox v1.30.1 (2023-01-16 16:39:18 UTC)"

### util-linux @ 2.36.1  (third-party, executable, confidence high)
- Files: `ramfs/bin/mount`, `ramfs/bin/umount`, `ramfs/lib/libmount.so.1`, `usr/bin/blkid`, `usr/bin/blkdiscard`, `usr/bin/blockdev`, `usr/bin/dmesg`, `usr/bin/flock`, `usr/bin/taskset`, `lib/libblkid.so.1.1.0`, `lib/libuuid.so.1.3.0`, `restsdk/restsdklib/libblkid.so.1.1.0`, `restsdk/restsdklib/libuuid.so.1.3.0`
- Version basis: banner "util-linux 2.36.1" in mount, blkid, blkdiscard, blockdev, dmesg, flock, taskset; libblkid.so.1.1.0 contains 2.36.1
- Note: restsdk/restsdklib/libblkid.so.1.1.0 carries the string 2.38.1

### mtd-utils @ 2.1.2  (third-party, executable, confidence medium)
- Files: `ramfs/usr/bin/flash_erase`, `ramfs/usr/bin/nanddump`, `ramfs/usr/bin/nandwrite`, `ramfs/usr/bin/ubiattach`, `ramfs/usr/bin/ubidetach`, `ramfs/usr/bin/ubiformat`, `ramfs/usr/bin/ubimkvol`
- Version basis: flash_erase prints "2.1.2" with "mtd-utils" version format; ubiformat "ubiformat version 2"

### gptfdisk @ 1.0.6  (third-party, executable, confidence high)
- Files: `ramfs/usr/bin/gdisk`
- Version basis: ramdisk usr/bin/gdisk string "GPT fdisk (gdisk) version " followed by 1.0.6

### apache-httpd @ 2.4.56  (third-party, executable, confidence high)
- Files: `usr/sbin/httpd`, `usr/sbin/htpasswd`, `usr/bin/rotatelogs`, `lib/apache_modules/mod_access_compat.so`, `lib/apache_modules/mod_actions.so`, `lib/apache_modules/mod_alias.so`, `lib/apache_modules/mod_allowmethods.so`, `lib/apache_modules/mod_asis.so`, `lib/apache_modules/mod_auth_basic.so`, `lib/apache_modules/mod_auth_digest.so`, `lib/apache_modules/mod_auth_form.so`, `lib/apache_modules/mod_authn_anon.so`, `lib/apache_modules/mod_authn_core.so`, `lib/apache_modules/mod_authn_dbd.so`, `lib/apache_modules/mod_authn_dbm.so`, `lib/apache_modules/mod_authn_file.so`, `lib/apache_modules/mod_authn_socache.so`, `lib/apache_modules/mod_authz_core.so`, `lib/apache_modules/mod_authz_dbd.so`, `lib/apache_modules/mod_authz_dbm.so`, `lib/apache_modules/mod_authz_groupfile.so`, `lib/apache_modules/mod_authz_host.so`, `lib/apache_modules/mod_authz_owner.so`, `lib/apache_modules/mod_authz_user.so`, `lib/apache_modules/mod_autoindex.so`, `lib/apache_modules/mod_buffer.so`, `lib/apache_modules/mod_cache.so`, `lib/apache_modules/mod_cache_disk.so`, `lib/apache_modules/mod_cache_socache.so`, `lib/apache_modules/mod_cern_meta.so`, `lib/apache_modules/mod_cgi.so`, `lib/apache_modules/mod_cgid.so`, `lib/apache_modules/mod_charset_lite.so`, `lib/apache_modules/mod_data.so`, `lib/apache_modules/mod_dav.so`, `lib/apache_modules/mod_dav_fs.so`, `lib/apache_modules/mod_dav_lock.so`, `lib/apache_modules/mod_dbd.so`, `lib/apache_modules/mod_deflate.so`, `lib/apache_modules/mod_dialup.so`, `lib/apache_modules/mod_dir.so`, `lib/apache_modules/mod_dumpio.so`, `lib/apache_modules/mod_echo.so`, `lib/apache_modules/mod_env.so`, `lib/apache_modules/mod_expires.so`, `lib/apache_modules/mod_ext_filter.so`, `lib/apache_modules/mod_file_cache.so`, `lib/apache_modules/mod_filter.so`, `lib/apache_modules/mod_flvx.so`, `lib/apache_modules/mod_headers.so`, `lib/apache_modules/mod_heartbeat.so`, `lib/apache_modules/mod_heartmonitor.so`, `lib/apache_modules/mod_include.so`, `lib/apache_modules/mod_info.so`, `lib/apache_modules/mod_lbmethod_bybusyness.so`, `lib/apache_modules/mod_lbmethod_byrequests.so`, `lib/apache_modules/mod_lbmethod_bytraffic.so`, `lib/apache_modules/mod_lbmethod_heartbeat.so`, `lib/apache_modules/mod_log_config.so`, `lib/apache_modules/mod_log_debug.so`, `lib/apache_modules/mod_log_forensic.so`, `lib/apache_modules/mod_logio.so`, `lib/apache_modules/mod_macro.so`, `lib/apache_modules/mod_mime.so`, `lib/apache_modules/mod_mime_magic.so`, `lib/apache_modules/mod_mpm_event.so`, `lib/apache_modules/mod_mpm_prefork.so`, `lib/apache_modules/mod_mpm_worker.so`, `lib/apache_modules/mod_negotiation.so`, `lib/apache_modules/mod_proxy.so`, `lib/apache_modules/mod_proxy_ajp.so`, `lib/apache_modules/mod_proxy_balancer.so`, `lib/apache_modules/mod_proxy_connect.so`, `lib/apache_modules/mod_proxy_express.so`, `lib/apache_modules/mod_proxy_fcgi.so`, `lib/apache_modules/mod_proxy_fdpass.so`, `lib/apache_modules/mod_proxy_ftp.so`, `lib/apache_modules/mod_proxy_hcheck.so`, `lib/apache_modules/mod_proxy_html.so`, `lib/apache_modules/mod_proxy_http.so`, `lib/apache_modules/mod_proxy_scgi.so`, `lib/apache_modules/mod_proxy_uwsgi.so`, `lib/apache_modules/mod_proxy_wstunnel.so`, `lib/apache_modules/mod_ratelimit.so`, `lib/apache_modules/mod_reflector.so`, `lib/apache_modules/mod_remoteip.so`, `lib/apache_modules/mod_reqtimeout.so`, `lib/apache_modules/mod_request.so`, `lib/apache_modules/mod_rewrite.so`, `lib/apache_modules/mod_security2.so`, `lib/apache_modules/mod_sed.so`, `lib/apache_modules/mod_session.so`, `lib/apache_modules/mod_session_cookie.so`, `lib/apache_modules/mod_session_dbd.so`, `lib/apache_modules/mod_setenvif.so`, `lib/apache_modules/mod_slotmem_plain.so`, `lib/apache_modules/mod_slotmem_shm.so`, `lib/apache_modules/mod_socache_dbm.so`, `lib/apache_modules/mod_socache_memcache.so`, `lib/apache_modules/mod_socache_shmcb.so`, `lib/apache_modules/mod_speling.so`, `lib/apache_modules/mod_ssl.so`, `lib/apache_modules/mod_status.so`, `lib/apache_modules/mod_substitute.so`, `lib/apache_modules/mod_unique_id.so`, `lib/apache_modules/mod_unixd.so`, `lib/apache_modules/mod_userdir.so`, `lib/apache_modules/mod_usertrack.so`, `lib/apache_modules/mod_version.so`, `lib/apache_modules/mod_vhost_alias.so`, `lib/apache_modules/mod_watchdog.so`, `lib/apache_modules/mod_xml2enc.so`, `lib/apache_modules/mod_xsendfile.so`
- Version basis: httpd banner "Apache/2.4.56 (Unix)"; mod_ssl.so contains "mod_ssl/2.4.56"

### apr @ 1.7.0  (third-party, shared-library, confidence high)
- Files: `lib/libapr-1.so.0.7.0`
- Version basis: libapr-1.so.0.7.0 file name and string 1.7.0

### apr-util @ 1.6.1  (third-party, shared-library, confidence high)
- Files: `lib/libaprutil-1.so.0.6.1`
- Version basis: libaprutil-1.so.0.6.1 file name and string 1.6.1

### modsecurity @ 2.9.3  (third-party, shared-library, confidence high)
- Files: `lib/apache_modules/mod_security2.so`
- Version basis: mod_security2.so string "ModSecurity for Apache/2.9.3 (http://www.modsecurity.org/)"

### owasp-crs @ 3.3.0  (third-party, script, confidence high)
- Files: `apache2/conf/modsecurity/rules/REQUEST-901-INITIALIZATION.conf`, `apache2/conf/modsecurity/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`, `apache2/conf/modsecurity/rules/REQUEST-903.9001-DRUPAL-EXCLUSION-RULES.conf`, `apache2/conf/modsecurity/rules/REQUEST-903.9002-WORDPRESS-EXCLUSION-RULES.conf`, `apache2/conf/modsecurity/rules/REQUEST-903.9003-NEXTCLOUD-EXCLUSION-RULES.conf`, `apache2/conf/modsecurity/rules/REQUEST-903.9004-DOKUWIKI-EXCLUSION-RULES.conf`, `apache2/conf/modsecurity/rules/REQUEST-903.9005-CPANEL-EXCLUSION-RULES.conf`, `apache2/conf/modsecurity/rules/REQUEST-903.9006-XENFORO-EXCLUSION-RULES.conf`, `apache2/conf/modsecurity/rules/REQUEST-905-COMMON-EXCEPTIONS.conf`, `apache2/conf/modsecurity/rules/REQUEST-910-IP-REPUTATION.conf`, `apache2/conf/modsecurity/rules/REQUEST-911-METHOD-ENFORCEMENT.conf`, `apache2/conf/modsecurity/rules/REQUEST-912-DOS-PROTECTION.conf`, `apache2/conf/modsecurity/rules/REQUEST-913-SCANNER-DETECTION.conf`, `apache2/conf/modsecurity/rules/REQUEST-920-PROTOCOL-ENFORCEMENT.conf`, `apache2/conf/modsecurity/rules/REQUEST-921-PROTOCOL-ATTACK.conf`, `apache2/conf/modsecurity/rules/REQUEST-930-APPLICATION-ATTACK-LFI.conf`, `apache2/conf/modsecurity/rules/REQUEST-931-APPLICATION-ATTACK-RFI.conf`, `apache2/conf/modsecurity/rules/REQUEST-932-APPLICATION-ATTACK-RCE.conf`, `apache2/conf/modsecurity/rules/REQUEST-933-APPLICATION-ATTACK-PHP.conf`, `apache2/conf/modsecurity/rules/REQUEST-934-APPLICATION-ATTACK-NODEJS.conf`, `apache2/conf/modsecurity/rules/REQUEST-941-APPLICATION-ATTACK-XSS.conf`, `apache2/conf/modsecurity/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf`, `apache2/conf/modsecurity/rules/REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf`, `apache2/conf/modsecurity/rules/REQUEST-944-APPLICATION-ATTACK-JAVA.conf`, `apache2/conf/modsecurity/rules/REQUEST-949-BLOCKING-EVALUATION.conf`, `apache2/conf/modsecurity/rules/RESPONSE-950-DATA-LEAKAGES.conf`, `apache2/conf/modsecurity/rules/RESPONSE-951-DATA-LEAKAGES-SQL.conf`, `apache2/conf/modsecurity/rules/RESPONSE-952-DATA-LEAKAGES-JAVA.conf`, `apache2/conf/modsecurity/rules/RESPONSE-953-DATA-LEAKAGES-PHP.conf`, `apache2/conf/modsecurity/rules/RESPONSE-954-DATA-LEAKAGES-IIS.conf`, `apache2/conf/modsecurity/rules/RESPONSE-959-BLOCKING-EVALUATION.conf`, `apache2/conf/modsecurity/rules/RESPONSE-980-CORRELATION.conf`, `apache2/conf/modsecurity/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf`, `apache2/conf/modsecurity/crs-setup.conf`
- Version basis: rule files carry SecComponentSignature "OWASP_CRS/3.3.0" and ver:'OWASP_CRS/3.3.0' (comment header still says 3.1.0)

### mod_xsendfile @ not stated in image  (third-party, shared-library, confidence high)
- Files: `lib/apache_modules/mod_xsendfile.so`
- Version basis: xsendfile_module, directive names xsendfile / xsendfileignoreetag, source file xsendfile.c; no release string

### php @ 7.4.33  (third-party, executable, confidence high)
- Files: `usr/bin/php`, `usr/sbin/php-fpm`
- Version basis: binary strings "PHP/7.4.33", "X-Powered-By: PHP/7.4.33", Zend Engine v3.4.0

### apcu @ 5.1.19  (third-party, shared-library, confidence high)
- Files: `lib/php_extension/apcu.so`
- Version basis: embedded source path .../php-apcu-5.1.19+4.0.11/apcu-5.1.19/apc_cache.c and string 5.1.19

### xdebug @ 3.0.2  (third-party, shared-library, confidence high)
- Files: `lib/php_extension/xdebug.so`
- Version basis: embedded source path .../xdebug-3.0.2/ and string 3.0.2

### oniguruma @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libonig.so.5.1.0`
- Version basis: libonig.so.5.1.0 (Oniguruma, regex library used by PHP mbstring); full release not stated

### mariadb-server @ 10.5.19  (third-party, executable, confidence high)
- Files: `mysql/libexec/mariadbd`, `usr/bin/mariadb`, `usr/bin/mariadb-admin`, `usr/bin/mariadb-check`, `usr/bin/mariadb-install-db`, `usr/bin/mariadb-secure-installation`, `usr/bin/mariadb-upgrade`, `usr/bin/mariadbd-safe`, `usr/bin/my_print_defaults`, `usr/bin/resolveip`, `mysql/share/mysql/mysql_system_tables.sql`
- Version basis: mariadbd string "10.5.19-MariaDB"; usr/bin/mariadb "10.5.19"; embedded paths wd-src/mariadb/mariadb/mariadb-10.5/

### mariadb-connector-c @ 3.1.20  (third-party, shared-library, confidence high)
- Files: `lib/libmariadb.so.3`
- Version basis: libmariadb.so.3 string 3.1.20 with MariaDB virtual IO plugin text

### python @ 3.9.2  (third-party, executable, confidence high)
- Files: `python39/bin/python3.9`, `python39/lib/python3.9/lib-dynload/_ssl.cpython-39-arm-linux-gnueabihf.so`, `python39/lib/python3.9/lib-dynload/_sqlite3.cpython-39-arm-linux-gnueabihf.so`
- Version basis: python39/bin/python3.9 contains 3.9.2 (lib/python3.9 stdlib tree)

### perl @ 5.32.1  (third-party, executable, confidence high)
- Files: `perl5/bin/perl`, `perl5/lib/libperl.so.5.32.1`, `perl5/lib/perl/5.32.1/Config.pm`
- Version basis: libperl.so.5.32.1 file name; Config.pm version => 5.32.1

### wsdd @ not stated in image  (third-party, script, confidence medium)
- Files: `usr/bin/wsdd`
- Version basis: Python script usr/bin/wsdd (Web Services Discovery daemon); no release string

### samba @ 4.13.13  (third-party, executable, confidence high)
- Files: `usr/bin/smbd`, `usr/bin/nmbd`, `usr/bin/smbclient`, `usr/bin/smbpasswd`, `usr/bin/net`, `usr/bin/testparm`, `usr/bin/wbinfo`, `usr/bin/winbindd`, `usr/bin/nmblookup`, `lib/vfs/catia.so`, `lib/vfs/fruit.so`, `lib/vfs/recycle.so`, `lib/vfs/streams_xattr.so`, `lib/security/pam_winbind.so`, `lib/libsmbd-base.so.0`, `lib/libsmbclient.so.0.6.0`, `lib/libsmbconf.so.0`, `lib/libsamba-cluster-support.so.0`, `lib/libsamba-credentials.so.0.0.1`, `lib/libsamba-debug.so.0`, `lib/libsamba-errors.so.1`, `lib/libsamba-hostconfig.so.0.0.1`, `lib/libsamba-modules.so.0`, `lib/libsamba-passdb.so.0.28.0`, `lib/libsamba-security.so.0`, `lib/libsamba-sockets.so.0`, `lib/libsamba-util.so.0.0.1`, `lib/libndr-krb5pac.so.0.0.1`, `lib/libndr-nbt.so.0.0.1`, `lib/libndr-samba.so.0`, `lib/libndr-samba4.so.0`, `lib/libndr-standard.so.0.0.1`, `lib/libndr.so.1.0.0`, `lib/libdcerpc-binding.so.0.0.1`, `lib/libdcerpc-pkt-auth.so.0`, `lib/libdcerpc-samba.so.0`, `lib/libdcerpc-samba4.so.0`, `lib/libdcerpc-samr.so.0.0.1`, `lib/libdcerpc-server-core.so.0.0.1`, `lib/libdcerpc.so.0.0.1`, `lib/libwbclient.so.0.15`, `lib/libnetapi.so.0`, `lib/libgensec.so.0`, `lib/libregistry.so.0`, `lib/libcli-cldap.so.0`, `lib/libcli-ldap-common.so.0`, `lib/libcli-ldap.so.0`, `lib/libcli-nbt.so.0`, `lib/libcli-smb-common.so.0`, `lib/libcli-spoolss.so.0`, `lib/libauth-unix-token.so.0`, `lib/libauth.so.0`, `lib/libauth4.so.0`, `lib/libauthkrb5.so.0`, `lib/libsmb-transport.so.0`, `lib/libsmbclient-raw.so.0`, `lib/libsmbd-shim.so.0`, `lib/libsmbldap.so.2`, `lib/libsmbldaphelper.so.0`, `lib/libsmbpasswdparser.so.0`, `lib/liblibsmb.so.0`, `lib/libmsrpc3.so.0`, `lib/libsecrets3.so.0`, `lib/libads.so.0`, `lib/libaddns.so.0`, `lib/libnss_winbind.so.2`, `lib/libnss_wins.so.2`
- Version basis: smbd, net, smbpasswd contain "4.13.13"; wbinfo "4.13.13-Debian"

### talloc @ 2.3.1  (third-party, shared-library, confidence high)
- Files: `lib/libtalloc.so.2.3.1`
- Version basis: SONAME file name libtalloc.so.2.3.1 (Samba library, full version in name)

### tdb @ 1.4.3  (third-party, shared-library, confidence high)
- Files: `lib/libtdb.so.1.4.3`
- Version basis: SONAME file name libtdb.so.1.4.3

### tevent @ 0.10.2  (third-party, shared-library, confidence high)
- Files: `lib/libtevent.so.0.10.2`
- Version basis: SONAME file name libtevent.so.0.10.2

### ldb @ 2.2.4  (third-party, shared-library, confidence high)
- Files: `lib/libldb.so.2.2.4`, `lib/libldb-cmdline.so.0`, `lib/libldb-key-value.so.0`, `lib/libldb-tdb-err-map.so.0`, `lib/libldb-tdb-int.so.0`, `lib/libldbsamba.so.0`
- Version basis: SONAME file name libldb.so.2.2.4

### net-snmp @ 5.9  (third-party, executable, confidence medium)
- Files: `usr/bin/snmpd`, `usr/bin/snmpget`, `usr/bin/snmptranslate`, `usr/bin/snmptrap`, `usr/bin/snmpwalk`, `lib/libnetsnmp.so.40.0.0`, `lib/libnetsnmpagent.so.40.0.0`, `lib/libnetsnmphelpers.so.40.0.0`, `lib/libnetsnmpmibs.so.40.0.0`, `files/snmp/mibs/AGENTX-MIB.txt`, `files/snmp/mibs/DISMAN-EVENT-MIB.txt`, `files/snmp/mibs/DISMAN-SCHEDULE-MIB.txt`, `files/snmp/mibs/DISMAN-SCRIPT-MIB.txt`, `files/snmp/mibs/EtherLike-MIB.txt`, `files/snmp/mibs/HCNUM-TC.txt`, `files/snmp/mibs/HOST-RESOURCES-MIB.txt`, `files/snmp/mibs/HOST-RESOURCES-TYPES.txt`, `files/snmp/mibs/IANA-ADDRESS-FAMILY-NUMBERS-MIB.txt`, `files/snmp/mibs/IANA-LANGUAGE-MIB.txt`, `files/snmp/mibs/IANA-RTPROTO-MIB.txt`, `files/snmp/mibs/IANAifType-MIB.txt`, `files/snmp/mibs/IF-INVERTED-STACK-MIB.txt`, `files/snmp/mibs/IF-MIB.txt`, `files/snmp/mibs/INET-ADDRESS-MIB.txt`, `files/snmp/mibs/IP-FORWARD-MIB.txt`, `files/snmp/mibs/IP-MIB.txt`, `files/snmp/mibs/IPV6-ICMP-MIB.txt`, `files/snmp/mibs/IPV6-MIB.txt`, `files/snmp/mibs/IPV6-TC.txt`, `files/snmp/mibs/IPV6-TCP-MIB.txt`, `files/snmp/mibs/IPV6-UDP-MIB.txt`, `files/snmp/mibs/MYCLOUDEX2ULTRA-MIB.txt`, `files/snmp/mibs/NET-SNMP-AGENT-MIB.txt`, `files/snmp/mibs/NET-SNMP-EXAMPLES-MIB.txt`, `files/snmp/mibs/NET-SNMP-EXTEND-MIB.txt`, `files/snmp/mibs/NET-SNMP-MIB.txt`, `files/snmp/mibs/NET-SNMP-PASS-MIB.txt`, `files/snmp/mibs/NET-SNMP-TC.txt`, `files/snmp/mibs/NET-SNMP-VACM-MIB.txt`, `files/snmp/mibs/NOTIFICATION-LOG-MIB.txt`, `files/snmp/mibs/RFC-1215.txt`, `files/snmp/mibs/RFC1155-SMI.txt`, `files/snmp/mibs/RFC1213-MIB.txt`, `files/snmp/mibs/RMON-MIB.txt`, `files/snmp/mibs/SCTP-MIB.txt`, `files/snmp/mibs/SMUX-MIB.txt`, `files/snmp/mibs/SNMP-COMMUNITY-MIB.txt`, `files/snmp/mibs/SNMP-FRAMEWORK-MIB.txt`, `files/snmp/mibs/SNMP-MPD-MIB.txt`, `files/snmp/mibs/SNMP-NOTIFICATION-MIB.txt`, `files/snmp/mibs/SNMP-PROXY-MIB.txt`, `files/snmp/mibs/SNMP-TARGET-MIB.txt`, `files/snmp/mibs/SNMP-USER-BASED-SM-MIB.txt`, `files/snmp/mibs/SNMP-USM-AES-MIB.txt`, `files/snmp/mibs/SNMP-USM-DH-OBJECTS-MIB.txt`, `files/snmp/mibs/SNMP-VIEW-BASED-ACM-MIB.txt`, `files/snmp/mibs/SNMPv2-CONF.txt`, `files/snmp/mibs/SNMPv2-MIB.txt`, `files/snmp/mibs/SNMPv2-SMI.txt`, `files/snmp/mibs/SNMPv2-TC.txt`, `files/snmp/mibs/SNMPv2-TM.txt`, `files/snmp/mibs/TCP-MIB.txt`, `files/snmp/mibs/TRANSPORT-ADDRESS-MIB.txt`, `files/snmp/mibs/UCD-DEMO-MIB.txt`, `files/snmp/mibs/UCD-DISKIO-MIB.txt`, `files/snmp/mibs/UCD-DLMOD-MIB.txt`, `files/snmp/mibs/UCD-IPFWACC-MIB.txt`, `files/snmp/mibs/UCD-SNMP-MIB.txt`, `files/snmp/mibs/UDP-MIB.txt`, `files/snmp/mibs/WDMYCLOUDEX2-MIB.txt`
- Version basis: libnetsnmp.so.40.0.0 string 5.9 and "NET-SNMP version: %s"; snmpd prints NET-SNMP version

### pure-ftpd @ 1.0.49  (third-party, executable, confidence high)
- Files: `usr/bin/pure-ftpd`, `usr/bin/pure-ftpd_s`
- Version basis: binary string "pure-ftpd v1.0.49" and "Pure-FTPd [privsep] [TLS]"

### openssh @ 8.4p1  (third-party, executable, confidence high)
- Files: `usr/sbin/sshd`, `usr/local/bin/ssh`, `usr/bin/scp`, `usr/bin/sftp`, `usr/bin/sftp-server`, `usr/bin/ssh-keygen`
- Version basis: sshd and ssh banner "OpenSSH_8.4p1"

### sshpass @ 1.09  (third-party, executable, confidence high)
- Files: `usr/bin/sshpass`
- Version basis: string "sshpass 1.09"

### openvpn @ 2.5.1  (third-party, executable, confidence high)
- Files: `usr/sbin/openvpn`
- Version basis: banner "OpenVPN 2.5.1 arm-unknown-linux-gnueabihf"

### ntp @ 4.2.8p15  (third-party, executable, confidence high)
- Files: `usr/sbin/sntp`
- Version basis: sntp banner "sntp 4.2.8p15@1.3728-o Mon Jan 16 ..." and "ntp 4.2.8p15"

### rsync @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/sbin/rsync`
- Version basis: rsync binary with bundled zlib 1.2.8 (strings "deflate 1.2.8 Copyright 1995-2013"); its own release string is not stated (the 3.0.7 string is a compatibility message)

### nfs-utils @ 1.3.3  (third-party, executable, confidence medium)
- Files: `sbin/mount.nfs`, `usr/sbin/exportfs`, `usr/sbin/rpc.mountd`, `usr/sbin/rpc.nfsd`, `usr/sbin/rpc.statd`
- Version basis: mount.nfs string "%s: (linux nfs-utils 1.3.3)"

### rpcbind @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/sbin/rpcbind`, `usr/sbin/rpcinfo`
- Version basis: rpcbind binary (strings "rpcbind: could not decode", rpcbind.lock); no release string

### cifs-utils @ 6.11  (third-party, executable, confidence medium)
- Files: `sbin/mount.cifs`
- Version basis: mount.cifs version string 6.11

### libtirpc @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libtirpc.so.3.0.0`
- Version basis: libtirpc.so.3.0.0 with libtirpc debug strings; release not stated

### avahi @ 0.8  (third-party, executable, confidence high)
- Files: `usr/bin/avahi-daemon`, `lib/libavahi-core.so.7.1.0`, `lib/libavahi-common.so.3.5.4`
- Version basis: avahi-daemon string "avahi 0.8"

### libdaemon @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libdaemon.so.0.5.0`
- Version basis: libdaemon.so.0.5.0 present; release not stated

### dbus @ 1.12.24  (third-party, executable, confidence high)
- Files: `usr/bin/dbus-daemon`, `usr/bin/dbus-uuidgen`, `lib/libdbus-1.so.3.19.15`
- Version basis: libdbus-1.so.3.19.15 and dbus-daemon contain 1.12.24

### rsyslog @ 8.2102.0  (third-party, executable, confidence high)
- Files: `usr/sbin/rsyslogd`, `lib/rsyslog/fmhash.so`, `lib/rsyslog/fmhttp.so`, `lib/rsyslog/imklog.so`, `lib/rsyslog/immark.so`, `lib/rsyslog/imtcp.so`, `lib/rsyslog/imudp.so`, `lib/rsyslog/imuxsock.so`, `lib/rsyslog/lmnet.so`, `lib/rsyslog/lmnetstrms.so`, `lib/rsyslog/lmnsd_ptcp.so`, `lib/rsyslog/lmregexp.so`, `lib/rsyslog/lmtcpclt.so`, `lib/rsyslog/lmtcpsrv.so`, `lib/rsyslog/lmzlibw.so`, `lib/rsyslog/mmexternal.so`, `lib/rsyslog/omtesting.so`
- Version basis: rsyslogd string "rsyslogd  8.2102.0" and swVersion="8.2102.0"

### libestr @ 0.1.10  (third-party, shared-library, confidence medium)
- Files: `lib/libestr.so.0.0.0`
- Version basis: string 0.1.10 in libestr.so.0.0.0

### libfastjson @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libfastjson.so.4.3.0`
- Version basis: libfastjson.so.4.3.0 (rsyslog JSON library); release not stated

### monit @ 5.27.2  (third-party, executable, confidence high)
- Files: `usr/bin/monit`
- Version basis: string "monit 5.27.2"

### atop @ 2.6.0  (third-party, executable, confidence medium)
- Files: `usr/bin/atop`, `usr/bin/atopacctd`
- Version basis: atop string 2.6.0 with "Version: %s - %s <gerlof.langeveld@atoptool.nl>"

### iperf @ 2.0.14a  (third-party, executable, confidence high)
- Files: `usr/bin/iperf`
- Version basis: banner "iperf version 2.0.14a (2 October 2020)"

### ethtool @ 5.9  (third-party, executable, confidence high)
- Files: `usr/sbin/ethtool`
- Version basis: banner "ethtool version 5.9"

### iproute2 @ 5.9.0  (third-party, executable, confidence medium)
- Files: `usr/sbin/ip`
- Version basis: usr/sbin/ip contains "ip utility, iproute2-%s" and 5.9.0

### sysstat @ 12.5.2  (third-party, executable, confidence medium)
- Files: `usr/sbin/sar.sysstat`, `usr/sbin/iostat`, `usr/sbin/mpstat`, `usr/sbin/pidstat`, `usr/sbin/sadc`
- Version basis: sar.sysstat string 12.5.2

### logrotate @ 3.18.0  (third-party, executable, confidence high)
- Files: `usr/sbin/logrotate`
- Version basis: string "logrotate 3.18.0"

### kmod @ 28  (third-party, executable, confidence high)
- Files: `usr/bin/kmod`, `lib/libkmod.so.2.3.6`
- Version basis: kmod prints "kmod version 28"

### sudo @ 1.9.5p2  (third-party, executable, confidence high)
- Files: `usr/bin/sudo`, `usr/bin/visudo`, `lib/sudoers.so`, `lib/libsudo_util.so.0.0.0`
- Version basis: sudo and visudo contain 1.9.5p2 ("Sudo version %s")

### bash @ 5.1.4  (third-party, executable, confidence high)
- Files: `usr/bin/bash`
- Version basis: string "@(#)Bash version 5.1.4(1) release GNU"

### coreutils @ 8.32  (third-party, executable, confidence medium)
- Files: `usr/bin/cp`, `usr/bin/du`
- Version basis: cp and du contain "GNU coreutils" and 8.32

### findutils @ 4.8.0  (third-party, executable, confidence medium)
- Files: `usr/bin/find`
- Version basis: find contains "GNU findutils" and 4.8.0

### gzip @ 1.10  (third-party, executable, confidence medium)
- Files: `usr/bin/gzip`, `usr/bin/gunzip`
- Version basis: gzip contains 1.10

### wget @ 1.21  (third-party, executable, confidence medium)
- Files: `usr/bin/wget`
- Version basis: wget string "GNU Wget %s" with 1.21

### curl @ 7.74.0  (third-party, executable, confidence high)
- Files: `usr/bin/curl`, `lib/libcurl.so.4.7.0`
- Version basis: curl banner "curl 7.74.0 (" and "libcurl/7.74.0"

### zip @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/bin/zip`, `usr/bin/unzip`
- Version basis: Info-ZIP zip/unzip binaries; release strings are format text only

### genisoimage @ 1.1.11  (third-party, executable, confidence high)
- Files: `usr/bin/genisoimage`
- Version basis: string "genisoimage 1.1.11"

### flex @ 2.6.4  (third-party, executable, confidence high)
- Files: `usr/bin/flex`
- Version basis: flex string 2.6.4

### xmlstarlet @ 1.6.1  (third-party, executable, confidence high)
- Files: `usr/bin/xmlstarlet`
- Version basis: string 1.6.1 and libxml2/libxslt "linked with" messages

### psmisc @ 23.4  (third-party, executable, confidence medium)
- Files: `usr/bin/fuser`
- Version basis: fuser string "psmisc" with 23.4

### net-tools @ 2.10  (third-party, executable, confidence medium)
- Files: `usr/bin/netstat`
- Version basis: netstat string "net-tools 2.10-alpha"

### shadow @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/bin/gpasswd`, `usr/bin/newgrp`, `usr/bin/chfn`, `usr/bin/groupdel`, `usr/bin/groupmod`, `usr/bin/userdel`, `usr/bin/usermod`
- Version basis: shadow-utils binaries (strings "shadow group passwords"); release not stated

### quota-tools @ 4.06  (third-party, executable, confidence medium)
- Files: `usr/bin/quotacheck`, `usr/bin/quotaon`, `usr/bin/repquota`, `usr/bin/setquota`
- Version basis: quotacheck and repquota contain 4.06

### procps-ng @ 3.3.17  (third-party, executable, confidence high)
- Files: `usr/sbin/pgrep`, `lib/libprocps.so.8.0.3`
- Version basis: pgrep string "procps-ng 3.3.17"

### e2fsprogs @ 1.46.2  (third-party, executable, confidence high)
- Files: `usr/bin/e2fsck`, `usr/bin/mke2fs`, `usr/bin/tune2fs`, `usr/bin/dumpe2fs`, `usr/bin/badblocks`, `usr/bin/resize2fs`, `lib/libext2fs.so.2.4`, `lib/libe2p.so.2.3`, `lib/libss.so.2.0`, `lib/libcom_err.so.2.1`
- Version basis: e2fsck and mke2fs contain 1.46.2

### smartmontools @ 7.2  (third-party, executable, confidence high)
- Files: `usr/bin/smartctl`
- Version basis: smartctl string "7.2 2020-12-30 r5155"

### mdadm @ 4.1  (third-party, executable, confidence high)
- Files: `usr/bin/mdadm`
- Version basis: banner "mdadm - v4.1 - 2018-10-01"

### cryptsetup @ 2.3.7  (third-party, executable, confidence high)
- Files: `usr/sbin/cryptsetup`, `lib/libcryptsetup.so.12.6.0`
- Version basis: cryptsetup banner "cryptsetup 2.3.7"; libcryptsetup string 2.3.7

### lvm2-device-mapper @ 1.02.175  (third-party, executable, confidence high)
- Files: `usr/sbin/dmsetup`, `lib/libdevmapper.so.1.02.1`
- Version basis: libdevmapper.so.1.02.1 string "1.02.175 (2021-01-08)"

### hdparm @ 9.60  (third-party, executable, confidence high)
- Files: `usr/bin/hdparm`
- Version basis: string "v9.60"

### sdparm @ 1.10  (third-party, executable, confidence medium)
- Files: `usr/bin/sdparm`
- Version basis: sdparm string 1.10

### sg3-utils @ 1.45  (third-party, executable, confidence high)
- Files: `usr/bin/sg_inq`, `usr/bin/sg_sat_identify`, `usr/bin/sg_sat_set_features`, `usr/bin/sg_scan`, `lib/libsgutils2-1.45.so.2.0.0`
- Version basis: libsgutils2-1.45.so.2.0.0 file name and sg_inq string 1.45

### pciutils @ 3.7.0  (third-party, executable, confidence high)
- Files: `usr/bin/setpci`, `lib/libpci.so.3.7.0`
- Version basis: libpci.so.3.7.0 file name (pciutils uses the package version as library version)

### open-iscsi @ 2.1.3  (third-party, executable, confidence high)
- Files: `usr/sbin/iscsiadm`, `usr/sbin/iscsid`, `lib/libopeniscsiusr.so.0.2.0`
- Version basis: iscsiadm and iscsid contain 2.1.3

### open-isns @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libisns.so.0`
- Version basis: libisns.so.0 isns_* symbols; release not stated

### fuse @ 2.9.9  (third-party, shared-library, confidence high)
- Files: `lib/libfuse.so.2`, `usr/sbin/fusermount`
- Version basis: libfuse.so.2 and fusermount contain 2.9.9

### gphotofs @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/sbin/gphotofs`
- Version basis: usr/sbin/gphotofs binary; release not stated

### libgphoto2 @ 2.5.27  (third-party, shared-library, confidence high)
- Files: `lib/libgphoto2.so.6.1.0`, `lib/libgphoto2_port.so.12.0.0`
- Version basis: libgphoto2.so.6.1.0 string "libgphoto2/2.5.27"

### nut @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/sbin/upsd`, `usr/sbin/upsmon`, `usr/sbin/upsdrvctl`, `usr/sbin/upssched`, `usr/sbin/upsc`, `usr/sbin/upscmd`, `usr/sbin/usbhid-ups`, `usr/sbin/blazer_usb`, `usr/sbin/bcmxcp_usb`, `usr/sbin/richcomm_usb`, `usr/sbin/tripplite_usb`, `lib/libupsclient.so.4.0.0`
- Version basis: upsd banner "Network UPS Tools upsd %s - http://www.networkupstools.org/"; release is a runtime format argument

### wide-dhcpv6 @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/bin/dhcp6c`, `usr/bin/dhcp6ctl`
- Version basis: dhcp6c and dhcp6ctl (WIDE DHCPv6 client, strings dhcp6c.conf, dhcp6cctlkey); release not stated

### lld2d @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/sbin/lld2d`
- Version basis: lld2d LLTD responder binary (string /etc/lld2d.conf); release not stated

### ez-ipupdate @ 3.0.11b8  (third-party, executable, confidence high)
- Files: `usr/bin/ez-ipupdate`
- Version basis: string 3.0.11b8 and source id ez-ipupdate.c,v 1.48

### noip2 @ 2.1.9  (third-party, executable, confidence medium)
- Files: `usr/bin/noip2`
- Version basis: noip2 string 2.1.9 ("Version Linux-%s")

### libupnp @ 1.8.4  (third-party, shared-library, confidence high)
- Files: `lib/libupnp.so.13.0.0`, `lib/libixml.so.10.0.1`
- Version basis: libupnp.so.13.0.0 string "Portable SDK for UPnP devices/1.8.4"

### tzdata @ 2021a  (third-party, data, confidence high)
- Files: `usr/share/zoneinfo/tzdata.zi`, `usr/share/zoneinfo/leap-seconds.list`
- Version basis: usr/share/zoneinfo/tzdata.zi header "# version 2021a"

### openssl @ 1.1.1n  (third-party, shared-library, confidence high)
- Files: `lib/libssl.so.1.1`, `lib/libcrypto.so.1.1`, `usr/sbin/openssl`, `restsdk/restsdklib/libssl.so.1.1`, `restsdk/restsdklib/libcrypto.so.1.1`
- Version basis: libssl, libcrypto and openssl CLI contain "OpenSSL 1.1.1n  15 Mar 2022"
- Note: restsdk/restsdklib/libssl.so.1.1 and libcrypto.so.1.1 carry "OpenSSL 1.1.1w  11 Sep 2023"

### zlib @ 1.2.11  (third-party, shared-library, confidence high)
- Files: `lib/libz.so.1.2.11`, `usr/sbin/rsync`, `lib/libmariadb.so.3`, `mysql/libexec/mariadbd`, `usr/bin/mariadb`, `usr/bin/mariadb-admin`, `usr/bin/mariadb-check`
- Version basis: libz.so.1.2.11 "deflate 1.2.11 Copyright 1995-2017"; static copies: 1.2.12 in libmariadb.so.3, mariadbd, mariadb, mariadb-admin, mariadb-check; 1.2.8 in rsync

### sqlite @ 3.34.1  (third-party, shared-library, confidence high)
- Files: `lib/libsqlite3.so.0.8.6`, `restsdk/restsdklib/libsqlite3.so.0.8.6`, `restsdk/bin/restsdk-server`
- Version basis: lib/libsqlite3.so.0.8.6 string 3.34.1 with source id 2021-01-20 14:10:07 10e20c0b...; restsdk libsqlite3 and restsdk-server carry 3.42.0 (2023-05-16 12:36:15 831d0fb2...)

### libxml2 @ 2.9.10  (third-party, shared-library, confidence high)
- Files: `lib/libxml2.so.2.9.10`
- Version basis: SONAME file name libxml2.so.2.9.10 (libxml2 uses the package version in the file name)

### libxslt @ 1.1.34  (third-party, shared-library, confidence high)
- Files: `lib/libxslt.so.1.1.34`, `lib/libexslt.so.0.8.20`
- Version basis: SONAME file name libxslt.so.1.1.34

### expat @ 2.2.10  (third-party, shared-library, confidence high)
- Files: `lib/libexpat.so.1.6.12`, `restsdk/restsdklib/libexpat.so.1.8.10`
- Version basis: libexpat.so.1.6.12 string "expat_2.2.10"; restsdk libexpat.so.1.8.10 "expat_2.5.0"

### pcre @ 8.39  (third-party, shared-library, confidence high)
- Files: `lib/libpcre.so.3.13.3`, `lib/libpcreposix.so.3.13.3`, `ramfs/lib/libpcre.so.3`, `usr/sbin/httpd`
- Version basis: libpcre.so.3.13.3 string "8.39 2016-06-14"; usr/sbin/httpd carries the same banner

### pcre2 @ 10.36  (third-party, shared-library, confidence high)
- Files: `lib/libpcre2-8.so.0.10.1`, `restsdk/restsdklib/libpcre2-8.so`, `restsdk/restsdklib/libpcre2-16.so`, `restsdk/restsdklib/libpcre2-32.so`, `restsdk/restsdklib/libpcre2-posix.so`
- Version basis: libpcre2-8.so.0.10.1 string "10.36 2020-12-04"; restsdk libpcre2-8/16/32 "10.40 2022-04-14"

### libpng @ 1.6.37  (third-party, shared-library, confidence high)
- Files: `lib/libpng16.so.16.37.0`, `restsdk/restsdklib/libpng16.so.16.40.0`
- Version basis: libpng16.so.16.37.0 string "libpng version 1.6.37 - April 14, 2019"; restsdk copy "libpng version 1.6.40 - June 21, 2023"

### libjpeg-turbo @ 2.0.6  (third-party, shared-library, confidence high)
- Files: `lib/libjpeg.so.62.3.0`, `restsdk/restsdklib/libjpeg.so.62.3.0`
- Version basis: lib/libjpeg.so.62.3.0 string "libjpeg-turbo version 2.0.6 (build 20210314)"; restsdk copy "2.1.5.1 (build 20240103)"

### libgd @ 2.3.0  (third-party, shared-library, confidence medium)
- Files: `lib/libgd.so.3.0.8`
- Version basis: libgd.so.3.0.8 contains 2.3.0

### freetype @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libfreetype.so.6.17.4`, `restsdk/restsdklib/libfreetype.so.6.20.0`
- Version basis: libfreetype.so.6.17.4 and restsdk libfreetype.so.6.20.0 (FreeType); release not stated in the bytes

### fontconfig @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libfontconfig.so.1.12.0`, `restsdk/restsdklib/libfontconfig.so.1.12.0`
- Version basis: libfontconfig.so.1.12.0 ("Fontconfig error: not freed" strings); release not stated

### libexif @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libexif.so.12.3.4`, `restsdk/restsdklib/libexif.so.12.3.4`
- Version basis: libexif.so.12.3.4 with "libexif-12"; release not stated

### libid3tag @ 0.15.1b  (third-party, shared-library, confidence medium)
- Files: `lib/libid3tag.so.0.3.0`
- Version basis: libid3tag.so.0.3.0 string "0.15.1 (beta)"

### flac @ 1.3.3  (third-party, shared-library, confidence high)
- Files: `lib/libFLAC.so.8.3.0`, `usr/bin/flac`
- Version basis: libFLAC.so.8.3.0 string "reference libFLAC 1.3.3 20190804"

### libogg @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libogg.so.0.8.4`
- Version basis: libogg.so.0.8.4; release not stated (SONAME libtool version only)

### libusb-compat @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libusb-0.1.so.4.4.4`
- Version basis: libusb-0.1.so.4.4.4 (libusb 0.1 compatibility library); release not stated

### libgcrypt @ 1.8.8  (third-party, shared-library, confidence high)
- Files: `lib/libgcrypt.so.20.2.8`
- Version basis: string "Libgcrypt 1.8.8"

### libgpg-error @ 1.38  (third-party, shared-library, confidence high)
- Files: `lib/libgpg-error.so.0.29.0`
- Version basis: libgpg-error.so.0.29.0 contains 1.38

### libassuan @ 2.5.3  (third-party, shared-library, confidence medium)
- Files: `lib/libassuan.so.0.8.3`
- Version basis: libassuan.so.0.8.3 contains 2.5.3

### gpgme @ 1.14.0  (third-party, shared-library, confidence high)
- Files: `lib/libgpgme.so.11.23.0`
- Version basis: string "GPGME 1.14.0"

### gnutls @ 3.7.1  (third-party, shared-library, confidence high)
- Files: `lib/libgnutls.so.30.29.1`, `lib/libgnutlsxx.so.28.1.0`
- Version basis: string "GnuTLS 3.7.1 logging"

### nettle @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libnettle.so.8.4`, `lib/libhogweed.so.6.4`
- Version basis: libnettle.so.8.4 and libhogweed.so.6.4 (nettle/hogweed); release not stated

### libtasn1 @ 4.16  (third-party, shared-library, confidence medium)
- Files: `lib/libtasn1.so.6.6.0`
- Version basis: libtasn1.so.6.6.0 contains 4.16

### p11-kit @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libp11-kit.so.0.3.0`
- Version basis: libp11-kit.so.0.3.0; release not stated

### libidn2 @ 2.3.0  (third-party, shared-library, confidence medium)
- Files: `lib/libidn2.so.0.3.7`
- Version basis: libidn2.so.0.3.7 contains 2.3.0

### libidn @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libidn.so.11.6.16`
- Version basis: libidn.so.11.6.16 (GNU libidn); release not stated

### libunistring @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libunistring.so.2.1.0`
- Version basis: libunistring.so.2.1.0; release not stated

### gmp @ 6.2.1  (third-party, shared-library, confidence medium)
- Files: `lib/libgmp.so.10.4.1`, `lib/libgmpxx.so.4.6.1`
- Version basis: libgmp.so.10.4.1 contains 6.2.1 and "GNU MP: Cannot allocate memory" messages

### mit-krb5 @ 1.18.3  (third-party, shared-library, confidence high)
- Files: `lib/libkrb5.so.3.3`, `lib/libgssapi_krb5.so.2.2`, `lib/libk5crypto.so.3.1`, `lib/libkrb5support.so.0.1`, `lib/libkdb5.so.10.0`, `lib/libkadm5srv_mit.so.12.0`, `lib/libgssrpc.so.4.2`, `lib/libverto.so.0.0`, `usr/bin/kinit`
- Version basis: libkrb5.so.3.3 string "krb5-1.18.3"

### openldap @ 2.4.57  (third-party, shared-library, confidence high)
- Files: `lib/libldap-2.4.so.2.11.5`, `lib/liblber-2.4.so.2.11.5`
- Version basis: libldap-2.4.so.2.11.5 string "OpenLDAP: libldap.la 2.4.57"

### cyrus-sasl @ 2.1.27  (third-party, shared-library, confidence high)
- Files: `lib/libsasl2.so.2.0.25`
- Version basis: libsasl2.so.2.0.25 contains 2.1.27 and "Cyrus SASL"

### berkeley-db @ 5.3.28  (third-party, shared-library, confidence high)
- Files: `lib/libdb-5.3.so`
- Version basis: string "Berkeley DB 5.3.28: (September  9, 2013)"

### tokyocabinet @ 1.4.48  (third-party, shared-library, confidence medium)
- Files: `lib/libtokyocabinet.so.9.11.0`
- Version basis: libtokyocabinet.so.9.11.0 contains 1.4.48

### file @ 5.39  (third-party, shared-library, confidence medium)
- Files: `lib/libmagic.so.1.0.0`
- Version basis: libmagic.so.1.0.0 contains 5.39

### icu @ 67.1  (third-party, shared-library, confidence high)
- Files: `lib/libicuuc.so.67.1`, `lib/libicui18n.so.67.1`, `lib/libicudata.so.67.1`
- Version basis: SONAME file names libicu*.so.67.1 and string 67.1

### readline @ 8.1  (third-party, shared-library, confidence high)
- Files: `lib/libreadline.so.8.1`
- Version basis: libreadline.so.8.1 file name and string 8.1

### ncurses @ 6.2.20201114  (third-party, shared-library, confidence high)
- Files: `lib/libtinfo.so.6.2`, `lib/libncurses.so.6.2`, `lib/libncursesw.so.6.2`
- Version basis: libtinfo.so.6.2 string "ncurses 6.2.20201114"

### libedit @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libedit.so.2.0.63`
- Version basis: libedit.so.2.0.63; release not stated

### libffi @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libffi.so.7.1.0`, `restsdk/restsdklib/libffi.so.8.1.2`
- Version basis: libffi.so.7.1.0 and restsdk libffi.so.8.1.2; release not stated

### zstd @ 1.4.8  (third-party, shared-library, confidence high)
- Files: `lib/libzstd.so.1.4.8`
- Version basis: libzstd.so.1.4.8 file name and string 1.4.8

### lz4 @ 1.9.3  (third-party, shared-library, confidence high)
- Files: `lib/liblz4.so.1.9.3`
- Version basis: liblz4.so.1.9.3 file name and string 1.9.3

### xz @ 5.2.5  (third-party, shared-library, confidence high)
- Files: `lib/liblzma.so.5.2.5`
- Version basis: liblzma.so.5.2.5 file name and string 5.2.5

### lzo @ 2.10  (third-party, shared-library, confidence medium)
- Files: `lib/liblzo2.so.2.0.0`
- Version basis: liblzo2.so.2.0.0 contains 2.10

### bzip2 @ 1.0.8  (third-party, shared-library, confidence high)
- Files: `lib/libbz2.so.1.0.4`
- Version basis: libbz2 string "1.0.8, 13-Jul-2019"

### json-c @ 0.15  (third-party, shared-library, confidence medium)
- Files: `lib/libjson-c.so.5.1.0`
- Version basis: libjson-c.so.5.1.0 contains 0.15

### libevent @ 2.1.12-stable  (third-party, shared-library, confidence high)
- Files: `lib/libevent-2.1.so.7.0.1`, `lib/libevent_core-2.1.so.7.0.1`, `lib/libevent_pthreads-2.1.so.7.0.1`, `usr/sbin/sntp`
- Version basis: libevent-2.1.so.7.0.1 string "2.1.12-stable"; sntp carries a bundled copy "2.1.5-beta"

### popt @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libpopt.so.0.0.1`
- Version basis: libpopt.so.0.0.1; release not stated

### libcap @ 2.44  (third-party, shared-library, confidence high)
- Files: `lib/libcap.so.2.44`
- Version basis: SONAME file name libcap.so.2.44 (libcap uses package version)

### libcap-ng @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libcap-ng.so.0.0.0`
- Version basis: libcap-ng.so.0.0.0; release not stated

### acl @ 2.2.53  (third-party, shared-library, confidence medium)
- Files: `lib/libacl.so.1.1.2253`
- Version basis: libacl.so.1.1.2253 (libtool version encodes 2.2.53)

### attr @ 2.4.48  (third-party, shared-library, confidence high)
- Files: `lib/libattr.so.1.1.2448`, `usr/bin/getfattr`
- Version basis: getfattr string 2.4.48; libattr.so.1.1.2448

### libbsd @ 0.11.3  (third-party, shared-library, confidence high)
- Files: `lib/libbsd.so.0.11.3`
- Version basis: SONAME file name libbsd.so.0.11.3

### libmd @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libmd.so.0.0.4`
- Version basis: libmd.so.0.0.4; release not stated

### libbpf @ 0.3.0  (third-party, shared-library, confidence high)
- Files: `lib/libbpf.so.0.3.0`
- Version basis: SONAME file name libbpf.so.0.3.0

### elfutils @ 0.183  (third-party, shared-library, confidence high)
- Files: `lib/libelf-0.183.so`
- Version basis: file name libelf-0.183.so

### audit @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libaudit.so.1.0.0`
- Version basis: libaudit.so.1.0.0; release not stated

### apparmor @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libapparmor.so.1.6.3`
- Version basis: libapparmor.so.1.6.3; release not stated

### linux-pam @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libpam.so.0.85.1`, `lib/libpam_misc.so.0.82.1`, `lib/libpamc.so.0.82.1`, `lib/security/pam_unix.so`
- Version basis: libpam.so.0.85.1, libpam_misc, pam_unix.so; release not stated

### systemd @ 247  (third-party, shared-library, confidence medium)
- Files: `lib/libsystemd.so.0.30.0`, `lib/libudev.so.1.7.0`
- Version basis: libsystemd.so.0.30.0 contains 247

### libargon2 @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libargon2.so.1`
- Version basis: libargon2.so.1; release not stated

### libmhash @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libmhash.so.2.0.1`
- Version basis: libmhash.so.2.0.1; release not stated

### libdbi @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libdbi.so.1.1.0`
- Version basis: libdbi.so.1.1.0; release not stated

### libinotifytools @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libinotifytools.so.0.4.1`
- Version basis: libinotifytools.so.0.4.1; release not stated

### cmocka @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libcmocka.so.0`
- Version basis: libcmocka.so.0; release not stated

### libnetfilter_conntrack @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libnetfilter_conntrack.so.3.7.0`, `lib/libnfnetlink.so.0.2.0`
- Version basis: libnetfilter_conntrack.so.3.7.0 and libnfnetlink.so.0.2.0; release not stated

### libmnl @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libmnl.so.0.2.0`
- Version basis: libmnl.so.0.2.0; release not stated

### iptables @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libxtables.so.12.4.0`, `lib/libip4tc.so.2.0.0`, `lib/libip6tc.so.2.0.0`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_AUDIT.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_CHECKSUM.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_CLASSIFY.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_CONNMARK.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_CONNSECMARK.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_CT.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_DSCP.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_HMARK.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_IDLETIMER.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_LED.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_MARK.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_NFLOG.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_NFQUEUE.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_RATEEST.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_SECMARK.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_SET.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_SYNPROXY.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_TCPMSS.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_TCPOPTSTRIP.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_TEE.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_TOS.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_TPROXY.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_TRACE.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_addrtype.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_bpf.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_cgroup.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_cluster.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_comment.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_connbytes.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_connlabel.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_connlimit.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_conntrack.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_cpu.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_dccp.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_devgroup.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_ecn.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_esp.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_hashlimit.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_helper.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_ipcomp.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_iprange.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_ipvs.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_length.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_limit.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_mac.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_multiport.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_nfacct.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_osf.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_owner.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_physdev.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_pkttype.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_policy.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_quota.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_recent.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_rpfilter.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_sctp.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_socket.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_standard.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_statistic.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_string.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_tcp.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_time.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_u32.so`, `usr/lib/arm-linux-gnueabihf/xtables/libxt_udp.so`
- Version basis: libxtables.so.12.4.0, libip4tc/libip6tc and the xtables extension modules; release not stated

### tcp-wrappers @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libwrap.so.0.7.6`
- Version basis: libwrap.so.0.7.6; release not stated

### libpkcs11-helper @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libpkcs11-helper.so.1.0.0`
- Version basis: libpkcs11-helper.so.1.0.0; release not stated

### libnsl @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libnsl.so.2.0.1`
- Version basis: libnsl.so.2.0.1; release not stated

### libcgic @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libcgic.so`
- Version basis: lib/libcgic.so exports the cgic CGI library (cgicXXXXXX temp file template); release not stated

### boost @ 1.74.0  (third-party, shared-library, confidence high)
- Files: `opt/wd/lib/boost/libboost_atomic.so.1.74.0`, `opt/wd/lib/boost/libboost_system.so.1.74.0`, `opt/wd/lib/boost/libboost_thread.so.1.74.0`
- Version basis: file names libboost_atomic.so.1.74.0, libboost_system.so.1.74.0, libboost_thread.so.1.74.0

### ffmpeg @ 5.1.3  (third-party, shared-library, confidence high)
- Files: `restsdk/restsdklib/libavcodec.so.59.37.100`, `restsdk/restsdklib/libavdevice.so.59.7.100`, `restsdk/restsdklib/libavfilter.so.8.44.100`, `restsdk/restsdklib/libavformat.so.59.27.100`, `restsdk/restsdklib/libavutil.so.57.28.100`, `restsdk/restsdklib/libswresample.so.4.7.100`, `restsdk/restsdklib/libswscale.so.6.7.100`
- Version basis: libavcodec/libavformat/libavutil/libavfilter/libavdevice/libswresample contain "FFmpeg version 5.1.3"; libavcodec.so.59.37.100 identifies Lavc59.37.100

### glib @ 2.66.8  (third-party, shared-library, confidence medium)
- Files: `lib/libglib-2.0.so.0.6600.8`, `restsdk/restsdklib/libglib-2.0.so.0.7500.0`, `restsdk/restsdklib/libgio-2.0.so.0.7500.0`, `restsdk/restsdklib/libgobject-2.0.so.0.7500.0`, `restsdk/restsdklib/libgmodule-2.0.so.0.7500.0`, `restsdk/restsdklib/libgthread-2.0.so.0.7500.0`
- Version basis: libglib-2.0.so.0.6600.8 (glib libtool scheme 6600.8 = 2.66.8); restsdk libs libglib-2.0.so.0.7500.0 and libgio-2.0 string 2.75.0

### libvips @ 8.14.3  (third-party, shared-library, confidence high)
- Files: `restsdk/restsdklib/libvips.so.42.16.3`, `restsdk/restsdklib/libvips-cpp.so.42.16.3`
- Version basis: libvips.so.42.16.3 string 8.14.3

### libtiff @ 4.5.1  (third-party, shared-library, confidence high)
- Files: `restsdk/restsdklib/libtiff.so.6.0.1`
- Version basis: string "LIBTIFF, Version 4.5.1"

### libwebp @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `restsdk/restsdklib/libwebp.so.7.1.7`, `restsdk/restsdklib/libwebpdecoder.so.3.1.7`, `restsdk/restsdklib/libwebpdemux.so.2.0.13`, `restsdk/restsdklib/libwebpmux.so.3.0.12`, `restsdk/restsdklib/libsharpyuv.so.0.0.1`
- Version basis: restsdk libwebp family; release not stated in strings

### openjpeg @ 2.5.0  (third-party, shared-library, confidence high)
- Files: `restsdk/restsdklib/libopenjp2.so.2.5.0`
- Version basis: libopenjp2.so.2.5.0 file name and string 2.5.0

### giflib @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `restsdk/restsdklib/libgif.so.7.2.0`
- Version basis: libgif.so.7.2.0; release not stated

### orc @ 0.4.34  (third-party, shared-library, confidence high)
- Files: `restsdk/restsdklib/liborc-0.4.so.0.34.0`, `restsdk/restsdklib/liborc-test-0.4.so.0.34.0`
- Version basis: file name liborc-0.4.so.0.34.0 and string 0.4.34

### geos @ 3.11.2  (third-party, shared-library, confidence high)
- Files: `restsdk/restsdklib/libgeos.so.3.11.2`, `restsdk/restsdklib/libgeos_c.so.1.17.2`
- Version basis: file name libgeos.so.3.11.2 and string 3.11.2

### proj @ 9.1.1  (third-party, shared-library, confidence high)
- Files: `restsdk/restsdklib/libproj.so.25.9.1.1`
- Version basis: file name libproj.so.25.9.1.1 and string 9.1.1

### spatialite @ 5.0.1  (third-party, shared-library, confidence high)
- Files: `restsdk/restsdklib/libspatialite.so.7.1.2`, `restsdk/restsdklib/mod_spatialite.so.7.1.0`
- Version basis: libspatialite and mod_spatialite contain 5.0.1 with "SpatiaLite version ..: %s"

### libraw @ 0.21.1  (third-party, shared-library, confidence high)
- Files: `restsdk/restsdklib/libraw.so.23.0.0`, `restsdk/restsdklib/libraw_r.so.23.0.0`
- Version basis: string "0.21.1-Release"

### poppler @ 23.08.0  (third-party, shared-library, confidence high)
- Files: `restsdk/restsdklib/libpoppler.so.130.0.0`, `restsdk/restsdkbin/pdfinfo`, `restsdk/restsdkbin/pdftoppm`, `restsdk/restsdkbin/pdftotext`
- Version basis: libpoppler.so.130.0.0 and pdfinfo contain 23.08.0 ("pdfinfo version %s")

### jemalloc @ 5.3.0  (third-party, shared-library, confidence high)
- Files: `restsdk/restsdklib/libjemalloc.so.2`
- Version basis: string "5.3.0-0-g54eaed1d8b56b1aa528be3bdd1877e59c56f..."

### tensorflow-lite @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `restsdk/restsdklib/libtensorflowlite_c.so`
- Version basis: libtensorflowlite_c.so ("TensorFlow Lite delegate indexed at %zu" strings); release not unambiguously stated

### libiconv @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libiconv.so.2.6.1`, `restsdk/restsdklib/libiconv.so.2.6.1`, `restsdk/restsdklib/libcharset.so.1.0.0`
- Version basis: GNU libiconv libiconv.so.2.6.1 with libiconv_version symbol; release not stated

### go @ 1.20.12  (third-party, executable, confidence high)
- Files: `restsdk/bin/restsdk-server`, `restsdk/bin/restsdk-serverd`, `otaclient/bin/otaclient`, `otaclient/bin/otaclientd`, `usr/sbin/nasAdmin`
- Version basis: Go build info: restsdk-server go1.20.12, otaclient go1.20.7, nasAdmin go1.19.6 (statically linked Go runtime and standard library)

### cloud.google.com/go @ v0.82.1-0.20210527184357-8a28ff6cebf2  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.82.1-0.20210527184357-8a28ff6cebf2 restsdk/bin/restsdk-server

### github.com/BurntSushi/toml @ v1.2.1  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v1.2.1 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/GehirnInc/crypt @ v0.0.0-20200316065508-bb7000b8a962  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v0.0.0-20200316065508-bb7000b8a962 usr/sbin/nasAdmin

### github.com/OneOfOne/go-utils @ v0.0.0-20180319162427-6019ff89a94e  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.0-20180319162427-6019ff89a94e restsdk/bin/restsdk-server

### github.com/Unknwon/goconfig @ v0.0.0-20160828124905-5aa4f8cd5a47  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.0-20160828124905-5aa4f8cd5a47 restsdk/bin/restsdk-server

### github.com/VividCortex/ewma @ v1.2.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.2.0 restsdk/bin/restsdk-server

### github.com/aaaton/golem @ v0.0.0-20200405085630-c3c45fd90e1e  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.0-20200405085630-c3c45fd90e1e restsdk/bin/restsdk-server

### github.com/aofei/mimesniffer @ v1.2.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.2.0 restsdk/bin/restsdk-server

### github.com/aws/aws-sdk-go @ v1.44.106  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.44.106 restsdk/bin/restsdk-server

### github.com/bits-and-blooms/bitset @ v1.3.1  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.3.1 restsdk/bin/restsdk-server

### github.com/bits-and-blooms/bloom/v3 @ v3.3.1  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v3.3.1 restsdk/bin/restsdk-server

### github.com/cavaliergopher/grab/v3 @ v3.0.1  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient: v3.0.1 otaclient/bin/otaclient

### github.com/cloudfoundry/gosigar @ v1.3.4  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v1.3.4 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/containers/storage @ v1.44.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.44.0 restsdk/bin/restsdk-server

### github.com/deckarep/golang-set @ v1.7.2-0.20180927150649-699df6a3acf6  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.7.2-0.20180927150649-699df6a3acf6 restsdk/bin/restsdk-server

### github.com/dhowden/tag @ v0.0.0-20220618230019-adf36e896086  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.0-20220618230019-adf36e896086 restsdk/bin/restsdk-server

### github.com/dimchansky/utfbom @ v1.1.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.1.0 restsdk/bin/restsdk-server

### github.com/dimfeld/httptreemux @ v5.0.1+incompatible  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient: v5.0.1+incompatible otaclient/bin/otaclient

### github.com/dimfeld/httptreemux/v5 @ v5.4.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v5.4.0 restsdk/bin/restsdk-server

### github.com/docker/go-units @ v0.5.0  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v0.5.0 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/eclipse/paho.mqtt.golang @ v1.4.2  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.4.2 restsdk/bin/restsdk-server

### github.com/fsnotify/fsnotify @ v1.6.0  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v1.6.0 usr/sbin/nasAdmin

### github.com/go-playground/locales @ v0.14.1  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v0.14.1 usr/sbin/nasAdmin

### github.com/go-playground/universal-translator @ v0.18.1  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v0.18.1 usr/sbin/nasAdmin

### github.com/go-playground/validator/v10 @ v10.11.2  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v10.11.2 usr/sbin/nasAdmin

### github.com/godbus/dbus/v5 @ v5.1.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v5.1.0 restsdk/bin/restsdk-server

### github.com/golang-jwt/jwt/v4 @ v4.4.2  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v4.4.2 otaclient/bin/otaclient/restsdk/bin/restsdk-server, v4.5.0 usr/sbin/nasAdmin

### github.com/golang/groupcache @ v0.0.0-20210331224755-41bb18bfe9da  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.0-20210331224755-41bb18bfe9da restsdk/bin/restsdk-server

### github.com/golang/protobuf @ v1.5.2  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.5.2 restsdk/bin/restsdk-server

### github.com/golang/snappy @ v0.0.4  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v0.0.4 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/google/btree @ v1.1.2  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.1.2 restsdk/bin/restsdk-server

### github.com/googleapis/gax-go/v2 @ v2.0.6-0.20210427150809-933904ac9bf5  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v2.0.6-0.20210427150809-933904ac9bf5 restsdk/bin/restsdk-server

### github.com/gorilla/mux @ v1.8.0  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v1.8.0 usr/sbin/nasAdmin

### github.com/gorilla/websocket @ v1.5.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.5.0 restsdk/bin/restsdk-server

### github.com/hanwen/go-fuse/v2 @ v2.1.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v2.1.0 restsdk/bin/restsdk-server

### github.com/harrydb/go @ v0.0.0-20160105214235-0ff7a05d1aa4  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.0-20160105214235-0ff7a05d1aa4 restsdk/bin/restsdk-server

### github.com/hashicorp/golang-lru @ v0.5.4  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v0.5.4 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/hashicorp/golang-lru/v2 @ v2.0.1  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v2.0.1 restsdk/bin/restsdk-server

### github.com/hidez8891/shm @ v0.0.0-20200313135933-0ec4df5f28c7  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.0-20200313135933-0ec4df5f28c7 restsdk/bin/restsdk-server

### github.com/huin/goupnp @ v1.1.0  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v1.1.0 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/jackpal/go-nat-pmp @ v1.0.2  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v1.0.2 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/jdeng/goheif @ v0.0.0-20200323230657-a0d6a8b3e68f  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.0-20200323230657-a0d6a8b3e68f restsdk/bin/restsdk-server

### github.com/jdkato/prose/v2 @ v2.0.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v2.0.0 restsdk/bin/restsdk-server

### github.com/jmespath/go-jmespath @ v0.4.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.4.0 restsdk/bin/restsdk-server

### github.com/josharian/native @ v1.0.1-0.20220222152702-a938fb150d47  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v1.0.1-0.20220222152702-a938fb150d47 otaclient/bin/otaclient/restsdk/bin/restsdk-server, v1.0.0 usr/sbin/nasAdmin

### github.com/jpillora/ipfilter @ v1.2.9  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v1.2.9 usr/sbin/nasAdmin

### github.com/jsimonetti/rtnetlink @ v1.2.3  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v1.2.3 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/karrick/godirwalk @ v1.17.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.17.0 restsdk/bin/restsdk-server

### github.com/leodido/go-urn @ v1.2.1  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v1.2.1 usr/sbin/nasAdmin

### github.com/lestrrat-go/blackmagic @ v1.0.1  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server: v1.0.1 otaclient/bin/otaclient/restsdk/bin/restsdk-server

### github.com/lestrrat-go/httpcc @ v1.0.1  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server: v1.0.1 otaclient/bin/otaclient/restsdk/bin/restsdk-server

### github.com/lestrrat-go/httprc @ v1.0.4  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server: v1.0.4 otaclient/bin/otaclient/restsdk/bin/restsdk-server

### github.com/lestrrat-go/iter @ v1.0.2  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server: v1.0.2 otaclient/bin/otaclient/restsdk/bin/restsdk-server

### github.com/lestrrat-go/jwx/v2 @ v2.0.6  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server: v2.0.6 otaclient/bin/otaclient/restsdk/bin/restsdk-server

### github.com/lestrrat-go/option @ v1.0.0  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server: v1.0.0 otaclient/bin/otaclient/restsdk/bin/restsdk-server

### github.com/mattn/go-pointer @ v0.0.1  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.1 restsdk/bin/restsdk-server

### github.com/mattn/go-sqlite3 @ v1.14.17  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.14.17 restsdk/bin/restsdk-server

### github.com/mattn/go-tflite @ v1.0.2-0.20210318232800-3817edb71599  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.0.2-0.20210318232800-3817edb71599 restsdk/bin/restsdk-server

### github.com/mdlayher/genetlink @ v1.2.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.2.0 restsdk/bin/restsdk-server

### github.com/mdlayher/netlink @ v1.6.2  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v1.6.2 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/mdlayher/socket @ v0.2.3  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v0.2.3 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/miekg/dns @ v1.1.50  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v1.1.50 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/mingrammer/commonregex @ v1.0.2-0.20191112072235-16880c65af72  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.0.2-0.20191112072235-16880c65af72 restsdk/bin/restsdk-server

### github.com/minio/sha256-simd @ v0.1.2-0.20190917233721-f675151bb5e1  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.1.2-0.20190917233721-f675151bb5e1 restsdk/bin/restsdk-server

### github.com/mitchellh/go-ps @ v1.0.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.0.0 restsdk/bin/restsdk-server

### github.com/moby/sys/mountinfo @ v0.6.2  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.6.2 restsdk/bin/restsdk-server

### github.com/montanaflynn/stats @ v0.6.6  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.6.6 restsdk/bin/restsdk-server

### github.com/ogier/pflag @ v0.0.2-0.20160129220114-45c278ab3607  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.2-0.20160129220114-45c278ab3607 restsdk/bin/restsdk-server

### github.com/oschwald/geoip2-golang @ v1.8.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.8.0 restsdk/bin/restsdk-server

### github.com/oschwald/maxminddb-golang @ v1.10.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.10.0 restsdk/bin/restsdk-server

### github.com/phuslu/iploc @ v1.0.20230201  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v1.0.20230201 usr/sbin/nasAdmin

### github.com/pkg/errors @ v0.9.1  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v0.9.1 restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/pkg/xattr @ v0.4.9  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.4.9 restsdk/bin/restsdk-server

### github.com/rcrowley/go-metrics @ v0.0.0-20201227073835-cf1acfcdf475  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v0.0.0-20201227073835-cf1acfcdf475 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/rs/cors @ v1.8.2  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v1.8.2 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/sirupsen/logrus @ v1.9.0  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v1.9.0 usr/sbin/nasAdmin

### github.com/spf13/pflag @ v1.0.5  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.0.5 restsdk/bin/restsdk-server

### github.com/syndtr/goleveldb @ v1.0.1-0.20220721030215-126854af5e6d  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v1.0.1-0.20220721030215-126854af5e6d otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/tomasen/realip @ v0.0.0-20180522021738-f0c99a92ddce  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v0.0.0-20180522021738-f0c99a92ddce usr/sbin/nasAdmin

### github.com/tsenart/tb @ v0.0.0-20151208215010-19f4c3d79d2b  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.0-20151208215010-19f4c3d79d2b restsdk/bin/restsdk-server

### github.com/twmb/murmur3 @ v1.1.6  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.1.6 restsdk/bin/restsdk-server

### github.com/ucarion/jcs @ v0.1.2  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server: v0.1.2 otaclient/bin/otaclient/restsdk/bin/restsdk-server

### github.com/ulikunitz/xz @ v0.5.10  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.5.10 restsdk/bin/restsdk-server

### github.com/ulule/limiter/v3 @ v3.11.0  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v3.11.0 usr/sbin/nasAdmin

### github.com/urfave/negroni/v3 @ v3.0.0  (third-party, static, confidence high)
- Files: `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of usr/sbin/nasAdmin: v3.0.0 usr/sbin/nasAdmin

### github.com/vmihailenco/msgpack/v5 @ v5.3.5  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v5.3.5 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### github.com/vmihailenco/tagparser/v2 @ v2.0.0  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v2.0.0 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### go.etcd.io/bbolt @ v1.3.6  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v1.3.6 otaclient/bin/otaclient/restsdk/bin/restsdk-server/usr/sbin/nasAdmin

### go.opencensus.io @ v0.23.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.23.0 restsdk/bin/restsdk-server

### go4.org @ v0.0.0-20200411211856-f5505b9728dd  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.0-20200411211856-f5505b9728dd restsdk/bin/restsdk-server

### golang.org/x/crypto @ v0.5.0  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v0.5.0 otaclient/bin/otaclient/restsdk/bin/restsdk-server, v0.6.0 usr/sbin/nasAdmin

### golang.org/x/image @ v0.6.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.6.0 restsdk/bin/restsdk-server

### golang.org/x/mod @ v0.8.0  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient: v0.8.0 otaclient/bin/otaclient

### golang.org/x/net @ v0.8.0  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v0.8.0 otaclient/bin/otaclient/restsdk/bin/restsdk-server, v0.6.0 usr/sbin/nasAdmin

### golang.org/x/oauth2 @ v0.4.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.4.0 restsdk/bin/restsdk-server

### golang.org/x/sync @ v0.1.0  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v0.1.0 otaclient/bin/otaclient/restsdk/bin/restsdk-server, v0.0.0-20220923202941-7f9b1623fab7 usr/sbin/nasAdmin

### golang.org/x/sys @ v0.6.0  (third-party, static, confidence high)
- Files: `otaclient/bin/otaclient`, `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of otaclient/bin/otaclient, restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v0.6.0 otaclient/bin/otaclient/restsdk/bin/restsdk-server, v0.5.0 usr/sbin/nasAdmin

### golang.org/x/term @ v0.6.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.6.0 restsdk/bin/restsdk-server

### golang.org/x/text @ v0.8.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`, `usr/sbin/nasAdmin`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server, usr/sbin/nasAdmin: v0.8.0 restsdk/bin/restsdk-server, v0.7.0 usr/sbin/nasAdmin

### gonum.org/v1/gonum @ v0.8.1-0.20201012212427-dc8c08689a09  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.8.1-0.20201012212427-dc8c08689a09 restsdk/bin/restsdk-server

### google.golang.org/api @ v0.47.1-0.20210530115802-57181849c3e5  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.47.1-0.20210530115802-57181849c3e5 restsdk/bin/restsdk-server

### google.golang.org/genproto @ v0.0.0-20210701191553-46259e63a0a9  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.0.0-20210701191553-46259e63a0a9 restsdk/bin/restsdk-server

### google.golang.org/grpc @ v1.45.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.45.0 restsdk/bin/restsdk-server

### google.golang.org/protobuf @ v1.28.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.28.0 restsdk/bin/restsdk-server

### gopkg.in/natefinch/lumberjack.v2 @ v2.0.0  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v2.0.0 restsdk/bin/restsdk-server

### gopkg.in/neurosnap/sentences.v1 @ v1.0.7  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v1.0.7 restsdk/bin/restsdk-server

### vitess.io/vitess @ v0.15.2  (third-party, static, confidence high)
- Files: `restsdk/bin/restsdk-server`
- Version basis: Go buildinfo module table (dep lines) of restsdk/bin/restsdk-server: v0.15.2 restsdk/bin/restsdk-server

### jquery @ 3.5.1  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/js/jquery-3.5.1.min.js`
- Version basis: banner "jQuery v3.5.1" and file name

### jquery-ui @ 1.10.3  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/js/jquery-ui-1.10.3.min.js`, `web/pages/jquery/css/redmond/jquery-ui-1.10.3.min.css`, `web/pages/jquery/locale/jquery.ui.datepicker-cs_CZ.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-de_DE.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-en_US.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-es_ES.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-fr_FR.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-hu_HU.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-it_IT.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-ja_JP.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-ko_KR.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-nl_NL.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-no_NO.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-pl_PL.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-pt_BR.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-ru_RU.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-sv_SE.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-tr_TR.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-zh_CN.min.js`, `web/pages/jquery/locale/jquery.ui.datepicker-zh_TW.min.js`
- Version basis: banner "jQuery UI - v1.10.3"

### jquery-migrate @ 1.4.1  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/js/jquery-migrate-1.4.1.min.js`
- Version basis: banner "jQuery Migrate - v1.4.1"

### flexigrid @ 1.1  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/flexigrid/js/flexigrid.js`
- Version basis: banner "Flexigrid for jQuery - v1.1"

### jquery-form @ 3.51.0  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/js/jquery.form.js`, `web/pages/jquery/jquery.form.js`
- Version basis: banner "jQuery Form Plugin version: 3.51.0-2014.06.20"

### jquery-tools @ 1.2.7  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/js/jquery.tools-1.2.7.min.js`, `web/pages/jquery/js/jquery.tools.expose-1.2.7.js`, `web/pages/jquery/js/jquery.tools.expose-1.2.7.min.js`
- Version basis: banner "jQuery Tools v1.2.7" and file names

### jscrollpane @ 2.0.14  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/jScrollPane/script/jquery.jscrollpane.min.js`
- Version basis: banner "jScrollPane - v2.0.14"

### jquery-mousewheel @ 3.0.6  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/jScrollPane/script/jquery.mousewheel.min.js`
- Version basis: banner "Version: 3.0.6" (Brandon Aaron)

### mwheelintent @ 1.2  (third-party, web-asset, confidence medium)
- Files: `web/pages/jquery/jScrollPane/script/mwheelIntent.js`
- Version basis: header "@version 1.2" (trixta)

### jquery-placeholder @ 0.7.0  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/jquery-placeholder/jquery.placeholder.js`, `web/pages/jquery/jquery-placeholder/jquery.placeholder.css`
- Version basis: banner "jQuery Placeholder Plugin - v0.7.0"

### jqueryfiletree @ 1.01  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/jqueryFileTree/js/jqueryFileTree.js`
- Version basis: header "Version 1.01"

### date-format @ 1.2.3  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/date_format-1.2.3.js`, `web/pages/function/date_format.js`
- Version basis: banner "Date Format 1.2.3" and file name

### jquery-checkbox @ 1.3.0-beta.1  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/jquery.checkbox.js`
- Version basis: header "@version 1.3.0 Beta 1"

### jquery-numeric @ 1.3  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/jquery.numeric.js`
- Version basis: header "Version 1.3" (Sam Collett)

### jquery-cookie @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `web/pages/jquery/jquery.cookie/jquery.cookie.js`, `web/pages/jquery/jquery.cookie/jquery.cookie.pack.js`
- Version basis: header "Cookie plugin, Copyright (c) 2006 Klaus Hartl"; no release number

### flot @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `web/pages/jquery/js/jquery.flot.min.js`, `web/pages/jquery/js/jquery.flot.crosshair.min.js`, `web/pages/jquery/jquery.pie/jquery.flot.pie.min.js`
- Version basis: jquery.flot.min.js, jquery.flot.crosshair.min.js, jquery.flot.pie.min.js (Flot plotting plugins, color helper B.color.make); no release string

### excanvas @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `web/pages/jquery/js/excanvas.min.js`
- Version basis: excanvas.min.js (ExplorerCanvas canvas shim); no release string

### jquery-slider @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `web/pages/jquery/slider/js/jquery.slider.min.js`, `web/pages/jquery/slider/js/draggable-0.1.min.js`, `web/pages/jquery/slider/js/jquery.dependClass-0.1.min.js`, `web/pages/jquery/slider/js/tmpl.js`
- Version basis: jQuery jslider plugin ($.jslider) with draggable-0.1 and dependClass-0.1 helper files and John Resig micro-templating tmpl.js; no release string for the slider itself

### jshashtable @ 2.1  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/slider/js/jshashtable-2.1_src.min.js`
- Version basis: file name jshashtable-2.1_src.min.js

### jquery-numberformatter @ 1.2.3  (third-party, web-asset, confidence high)
- Files: `web/pages/jquery/slider/js/jquery.numberformatter-1.2.3.min.js`
- Version basis: file name jquery.numberformatter-1.2.3.min.js

### jquery-progressbar @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `web/pages/jquery/jquery.progressbar/js/jquery.progressbar.min.js`
- Version basis: jquery.progressbar.min.js ($.progressBar plugin); no release string

### browser-php @ 1.9.6  (third-party, script, confidence medium)
- Files: `web/pages/restSDK/browserAPI/src/Browser.php`, `web/pages/restSDK/browserAPI/composer.json`
- Version basis: src/Browser.php header @version 1.9.6; composer.json name cbschuld/browser.php; CHANGELOG.md newest released section [1.9.4] - 2019-07-09

### auth0/auth0-php @ 7.9.2  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/auth0/auth0-php/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists auth0/auth0-php 7.9.2

### auth0/php-jwt @ 3.3.4  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/auth0/php-jwt/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists auth0/php-jwt 3.3.4

### graham-campbell/result-type @ 1.0.1  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/graham-campbell/result-type/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists graham-campbell/result-type 1.0.1

### guzzlehttp/guzzle @ 7.3.0  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/guzzlehttp/guzzle/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists guzzlehttp/guzzle 7.3.0

### guzzlehttp/promises @ 1.4.1  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/guzzlehttp/promises/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists guzzlehttp/promises 1.4.1

### guzzlehttp/psr7 @ 1.8.2  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/guzzlehttp/psr7/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists guzzlehttp/psr7 1.8.2

### phpoption/phpoption @ 1.7.5  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/phpoption/phpoption/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists phpoption/phpoption 1.7.5

### psr/http-client @ 1.0.1  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/psr/http-client/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists psr/http-client 1.0.1

### psr/http-message @ 1.0.1  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/psr/http-message/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists psr/http-message 1.0.1

### psr/simple-cache @ 1.0.1  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/psr/simple-cache/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists psr/simple-cache 1.0.1

### ralouphie/getallheaders @ 3.0.3  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/ralouphie/getallheaders/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists ralouphie/getallheaders 3.0.3

### symfony/polyfill-ctype @ 1.22.0  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/symfony/polyfill-ctype/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists symfony/polyfill-ctype 1.22.0

### symfony/polyfill-mbstring @ 1.22.0  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/symfony/polyfill-mbstring/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists symfony/polyfill-mbstring 1.22.0

### symfony/polyfill-php80 @ 1.22.0  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/symfony/polyfill-php80/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists symfony/polyfill-php80 1.22.0

### vlucas/phpdotenv @ 5.3.0  (third-party, script, confidence high)
- Files: `web/pages/auth0/vendor/vlucas/phpdotenv/composer.json`
- Version basis: web/pages/auth0/vendor/composer/installed.json lists vlucas/phpdotenv 5.3.0

### wd-mycloud-os5 @ 5.28.105  (vendor, program, confidence high)
- Files: `wd/usr/lib/libaatalk.so`, `wd/usr/lib/libaccount.so`, `wd/usr/lib/libafpif.so`, `wd/usr/lib/libalert.so`, `wd/usr/lib/libalpha_common.so`, `wd/usr/lib/libanalytic.so`, `wd/usr/lib/libapkg2.so`, `wd/usr/lib/libapollo.so`, `wd/usr/lib/libchkunsafelink.so`, `wd/usr/lib/libcodepage.so`, `wd/usr/lib/libctc.so`, `wd/usr/lib/libdm.so`, `wd/usr/lib/libdyn_edit_xml.so`, `wd/usr/lib/libftp.so`, `wd/usr/lib/libftp_allow.so`, `wd/usr/lib/libhdVerify.so`, `wd/usr/lib/libhwshare.so`, `wd/usr/lib/libiso_common.so`, `wd/usr/lib/libiso_creator.so`, `wd/usr/lib/libisomount.so`, `wd/usr/lib/libmail.so`, `wd/usr/lib/libmipc.so`, `wd/usr/lib/libmparseconf.so`, `wd/usr/lib/libportector.so`, `wd/usr/lib/libquota.so`, `wd/usr/lib/librecycle_bin.so`, `wd/usr/lib/librs232.so`, `wd/usr/lib/libschedulepwron.so`, `wd/usr/lib/libshare.so`, `wd/usr/lib/libsmart_read.so`, `wd/usr/lib/libsmbif.so`, `wd/usr/lib/libsmsconf.so`, `wd/usr/lib/libsnmp_lib.so`, `wd/usr/lib/libsnmpgetinfo.so`, `wd/usr/lib/libssl_encrypt.so`, `wd/usr/lib/libswp.so`, `wd/usr/lib/libtemperature.so`, `wd/usr/lib/libubi.so`, `wd/usr/lib/libusbinfo.so`, `wd/usr/lib/libwdlog.so.1`, `wd/usr/lib/libwipeit.so`, `wd/usr/lib/libwto.so`, `wd/usr/lib/php/src/wdlog/wdlog.php`, `wd/usr/sbin/Network_UPS`, `wd/usr/sbin/SetDate`, `wd/usr/sbin/UPS_Setting`, `wd/usr/sbin/account`, `wd/usr/sbin/account_mgr`, `wd/usr/sbin/afpcmd`, `wd/usr/sbin/alert_test`, `wd/usr/sbin/analyticlog`, `wd/usr/sbin/apkg`, `wd/usr/sbin/apkg_favorite`, `wd/usr/sbin/apollo`, `wd/usr/sbin/apps_alert`, `wd/usr/sbin/apps_beta`, `wd/usr/sbin/auto_fw`, `wd/usr/sbin/avahi_tm_serv`, `wd/usr/sbin/chk_blockip`, `wd/usr/sbin/chk_hotplug`, `wd/usr/sbin/chk_io`, `wd/usr/sbin/chk_quota`, `wd/usr/sbin/chk_sata`, `wd/usr/sbin/chk_update_firmware`, `wd/usr/sbin/chk_usbdev`, `wd/usr/sbin/config_set`, `wd/usr/sbin/ddns-start`, `wd/usr/sbin/del_apkg`, `wd/usr/sbin/diskmgr`, `wd/usr/sbin/do_reboot`, `wd/usr/sbin/e2igrow`, `wd/usr/sbin/fan_control`, `wd/usr/sbin/fireAlert`, `wd/usr/sbin/fsort`, `wd/usr/sbin/ftp`, `wd/usr/sbin/ftpcom`, `wd/usr/sbin/fvc`, `wd/usr/sbin/gen-web-conf`, `wd/usr/sbin/getexip`, `wd/usr/sbin/getinfo`, `wd/usr/sbin/halt`, `wd/usr/sbin/hdVerify`, `wd/usr/sbin/hiddenumount`, `wd/usr/sbin/iscsictl`, `wd/usr/sbin/isnsctl`, `wd/usr/sbin/isoMountIf`, `wd/usr/sbin/iso_mount`, `wd/usr/sbin/kick_rtc`, `wd/usr/sbin/led`, `wd/usr/sbin/libisomount.so`, `wd/usr/sbin/log_conf`, `wd/usr/sbin/logwdfw`, `wd/usr/sbin/logwdkernel`, `wd/usr/sbin/logwdmsg`, `wd/usr/sbin/logwdweb`, `wd/usr/sbin/mac_read`, `wd/usr/sbin/mac_write`, `wd/usr/sbin/mail_daemon`, `wd/usr/sbin/mcu_upgrade`, `wd/usr/sbin/mem_rw`, `wd/usr/sbin/mfg_start`, `wd/usr/sbin/mipc`, `wd/usr/sbin/mserver`, `wd/usr/sbin/mtd_check`, `wd/usr/sbin/mysqlmgr`, `wd/usr/sbin/network`, `wd/usr/sbin/nfs_config`, `wd/usr/sbin/nfs_usb`, `wd/usr/sbin/offl_chk`, `wd/usr/sbin/power_off_scheduling`, `wd/usr/sbin/prealloc`, `wd/usr/sbin/prtrscan`, `wd/usr/sbin/quota_monitor`, `wd/usr/sbin/quota_set`, `wd/usr/sbin/quota_tab_backup`, `wd/usr/sbin/random_chk_central`, `wd/usr/sbin/read_hidden_encryption`, `wd/usr/sbin/read_version`, `wd/usr/sbin/reboot`, `wd/usr/sbin/remove_alert`, `wd/usr/sbin/rescue_fw`, `wd/usr/sbin/rlog`, `wd/usr/sbin/rsyncom`, `wd/usr/sbin/rtc`, `wd/usr/sbin/sata_disk`, `wd/usr/sbin/sata_pwr_ctl`, `wd/usr/sbin/sataumount`, `wd/usr/sbin/save_mtd`, `wd/usr/sbin/scandisk`, `wd/usr/sbin/schedule_poweron`, `wd/usr/sbin/send_gen_mail`, `wd/usr/sbin/send_sms`, `wd/usr/sbin/set_lan_speed`, `wd/usr/sbin/set_pwm`, `wd/usr/sbin/set_wol`, `wd/usr/sbin/sevcd`, `wd/usr/sbin/smart_ch_hd_result`, `wd/usr/sbin/smart_report`, `wd/usr/sbin/smart_test`, `wd/usr/sbin/smbac`, `wd/usr/sbin/smbcmd`, `wd/usr/sbin/smbcom`, `wd/usr/sbin/smbcv`, `wd/usr/sbin/smbgp`, `wd/usr/sbin/smbif`, `wd/usr/sbin/snmp_tool`, `wd/usr/sbin/ssh_daemon`, `wd/usr/sbin/startup-mysql`, `wd/usr/sbin/stime`, `wd/usr/sbin/sys_diag`, `wd/usr/sbin/sysinfod`, `wd/usr/sbin/system_daemon`, `wd/usr/sbin/tool_ubi`, `wd/usr/sbin/up_read_daemon`, `wd/usr/sbin/up_send_ctl`, `wd/usr/sbin/up_send_daemon`, `wd/usr/sbin/updateHdState`, `wd/usr/sbin/updateMountStatus`, `wd/usr/sbin/updateWDDatabase`, `wd/usr/sbin/upload_apkg`, `wd/usr/sbin/upload_firmware`, `wd/usr/sbin/upnp_igdctrl`, `wd/usr/sbin/upnp_nas_xml`, `wd/usr/sbin/ups_info`, `wd/usr/sbin/upscan`, `wd/usr/sbin/usb_disk`, `wd/usr/sbin/usbmount`, `wd/usr/sbin/usbreset`, `wd/usr/sbin/usbumount`, `wd/usr/sbin/ve_ctl`, `wd/usr/sbin/vvctl`, `wd/usr/sbin/watchdog_setup`, `wd/usr/sbin/wdAutoMountAdm.pm`, `wd/usr/sbin/wd_compinit`, `wd/usr/sbin/wd_read_serial`, `wd/usr/sbin/wd_set_ip`, `wd/usr/sbin/wd_write_serial`, `wd/usr/sbin/wipeit`, `wd/usr/sbin/wto`, `wd/usr/sbin/xtables-legacy-multi`, `cgi/account_mgr.cgi`, `cgi/app_mgr/apkg_mgr.cgi`, `cgi/app_mgr/app_mgr.cgi`, `cgi/backup_mgr/remote_backup.cgi`, `cgi/backup_mgr/time_machine.cgi`, `cgi/codepage_mgr.cgi`, `cgi/disk_mgr/hd_config.cgi`, `cgi/disk_mgr/scan_dsk.cgi`, `cgi/disk_mgr/smart.cgi`, `cgi/disk_mgr/ve_mgr.cgi`, `cgi/disk_mgr/virtual_vol.cgi`, `cgi/folder_tree.cgi`, `cgi/home_mgr.cgi`, `cgi/iscsi_mgr.cgi`, `cgi/isomount_mgr.cgi`, `cgi/login_mgr.cgi`, `cgi/network_mgr.cgi`, `cgi/share.cgi`, `cgi/snmp_mgr.cgi`, `cgi/status_mgr.cgi`, `cgi/system_mgr.cgi`, `cgi/usb_device.cgi`, `localsbin/20-checkRAID.sh`, `localsbin/CheckRequiredCommands.sh`, `localsbin/CheckRequiredSystemDirectories.sh`, `localsbin/GoProFin.py`, `localsbin/LogDataSize.sh`, `localsbin/PullWdlogConfig.sh`, `localsbin/StorageSet.ini`, `localsbin/StorageTrans.py`, `localsbin/ackAlert.sh`, `localsbin/addUser.sh`, `localsbin/addUserVendor.sh`, `localsbin/addUser_apache.sh`, `localsbin/add_device_user.sh`, `localsbin/alert_email_config.sh`, `localsbin/changeOwner.sh`, `localsbin/changeRunLevel.pl`, `localsbin/checkAutoUpdate.sh`, `localsbin/checkForSshLogin.sh`, `localsbin/cleanAlert.sh`, `localsbin/clearAlerts.sh`, `localsbin/cmdDlnaServer.sh`, `localsbin/cmdMediaServer.sh`, `localsbin/cmdSmartTest.sh`, `localsbin/copyImage.sh`, `localsbin/copySaveSettingsToDir.sh`, `localsbin/createAlertDb.sh`, `localsbin/createDataVolume.sh`, `localsbin/createShare.sh`, `localsbin/createUsbSwapDrive.sh`, `localsbin/custom_booting_init.sh`, `localsbin/custom_shutdown.sh`, `localsbin/data-volume-config_helper.sh`, `localsbin/db_init.php`, `localsbin/deleteBackup.sh`, `localsbin/deleteShare.sh`, `localsbin/deleteUser.sh`, `localsbin/deleteUserVendor.sh`, `localsbin/deleteUser_apache.sh`, `localsbin/disk-param.sh`, `localsbin/disk_monitor.sh`, `localsbin/drive_helper.sh`, `localsbin/enableLocalSwap.sh`, `localsbin/envvars`, `localsbin/factoryRestore.sh`, `localsbin/formatDataVolume.sh`, `localsbin/freshUpdateFromFile.sh`, `localsbin/genApacheAccessRules.sh`, `localsbin/genApacheGroupsFile.sh`, `localsbin/genAppleVolumes.sh`, `localsbin/genHostsConfig.sh`, `localsbin/genItunesConfig.sh`, `localsbin/genMDNSResponderConfig.sh`, `localsbin/getAcl.sh`, `localsbin/getAgreement.sh`, `localsbin/getAutoFirmwareUpdateConfig.sh`, `localsbin/getBackupModTime.sh`, `localsbin/getBackupShareList.sh`, `localsbin/getBackupShares.sh`, `localsbin/getBackupSize.sh`, `localsbin/getCurrentFirmwareDesc.sh`, `localsbin/getDataVolumePercentUsed.sh`, `localsbin/getDataVolumeUsage.sh`, `localsbin/getDeviceDescription.sh`, `localsbin/getDeviceModelName.sh`, `localsbin/getDeviceName.sh`, `localsbin/getDlnaDbInfo.sh`, `localsbin/getDlnaServer.sh`, `localsbin/getDlnaServerConnectedList.sh`, `localsbin/getExternalStorageScan.sh`, `localsbin/getExtraNtpServer.sh`, `localsbin/getFirmwareUpdateStatus.sh`, `localsbin/getFixedNtpServer.sh`, `localsbin/getFreeSpaceStatus.sh`, `localsbin/getHddStandbyConfig.sh`, `localsbin/getMacAddress.sh`, `localsbin/getMediaServerConnectedList.sh`, `localsbin/getMediaServerDbInfo.sh`, `localsbin/getNetworkConfig.sh`, `localsbin/getNewFirmwareAvailable.sh`, `localsbin/getNewFirmwareUpgrade.sh`, `localsbin/getOwner.sh`, `localsbin/getRaEnhancedLogs.sh`, `localsbin/getRunLevel.pl`, `localsbin/getSaveSettingsList.sh`, `localsbin/getSerialNumber.sh`, `localsbin/getServiceStartup.sh`, `localsbin/getShareDescription.sh`, `localsbin/getShareMediaServing.sh`, `localsbin/getShareRemoteAccess.sh`, `localsbin/getShares.sh`, `localsbin/getSmartStatus.sh`, `localsbin/getSmartTestStatus.sh`, `localsbin/getSystemCapacity.sh`, `localsbin/getSystemHealth.sh`, `localsbin/getSystemLog.sh`, `localsbin/getSystemState.sh`, `localsbin/getTemperatureStatus.sh`, `localsbin/getTimeMachineConfig.sh`, `localsbin/getUpdateCounts.pm`, `localsbin/getUpnp_uuid.sh`, `localsbin/getUserInfo.sh`, `localsbin/getUserNameFromId.sh`, `localsbin/getUsers.sh`, `localsbin/getVolumeStatus.sh`, `localsbin/getWipeFactoryRestoreStatus.sh`, `localsbin/getWorkgroup.sh`, `localsbin/howMuchToDeleteToConvertLinearToRaid1.sh`, `localsbin/incUpdateCount.pm`, `localsbin/internalDrives.sh`, `localsbin/isFactoryFresh.sh`, `localsbin/jmeter.sh`, `localsbin/languageChange.sh`, `localsbin/ledConfig.sh`, `localsbin/ledCtrl.sh`, `localsbin/listMediaShares.sh`, `localsbin/logExtract.pl`, `localsbin/masterInstall.sh`, `localsbin/mionet_share_update.php`, `localsbin/modAcl.sh`, `localsbin/modAutoFirmwareUpdateConfig.sh`, `localsbin/modDeviceName.sh`, `localsbin/modDlnaDeviceDescription.sh`, `localsbin/modDlnaDeviceName.sh`, `localsbin/modDlnaServerEnable.sh`, `localsbin/modDlnaShareServing.sh`, `localsbin/modExtraNtpServer.sh`, `localsbin/modHddStandbyConfig.sh`, `localsbin/modMediaServerEnable.sh`, `localsbin/modShareDescription.sh`, `localsbin/modShareMediaServing.sh`, `localsbin/modShareName.sh`, `localsbin/modShareRemoteAccess.sh`, `localsbin/modUserName.sh`, `localsbin/modUserPassword.sh`, `localsbin/modWorkgroup.sh`, `localsbin/modifyUserVendor.sh`, `localsbin/monitorSmartStatus.sh`, `localsbin/monitorTemperature.sh`, `localsbin/monitorVolume.sh`, `localsbin/monitorio.sh`, `localsbin/multiStepConvertRAID.sh`, `localsbin/networkDhcp.sh`, `localsbin/notifyAckAlert.sh`, `localsbin/partitionDisk.sh`, `localsbin/privacyOptions.sh`, `localsbin/ps_mem.py`, `localsbin/queueReboot.sh`, `localsbin/raidMigrateLinearToRAID1.sh`, `localsbin/raidMigrateRAID1ToLinear.sh`, `localsbin/raid_configuration_status.sh`, `localsbin/raid_get_drives_info.sh`, `localsbin/raid_get_drives_status.sh`, `localsbin/raid_init.sh`, `localsbin/rescanItunes.sh`, `localsbin/resetButtonAction.sh`, `localsbin/restart_service.sh`, `localsbin/restoreConfig.sh`, `localsbin/restoreSettingsFromDir.sh`, `localsbin/restoreUserShareState.sh`, `localsbin/rotateApache.sh`, `localsbin/rotateLogs.sh`, `localsbin/saveConfigFile.sh`, `localsbin/saveUserShareState.sh`, `localsbin/schedulerAdd.sh`, `localsbin/schedulerExists.sh`, `localsbin/schedulerGet.sh`, `localsbin/schedulerRemove.sh`, `localsbin/sendAlert.sh`, `localsbin/setAfpSignature.sh`, `localsbin/setExternalStorageScan.sh`, `localsbin/setNetworkDhcp.sh`, `localsbin/setNetworkStatic.sh`, `localsbin/setServiceStartup.sh`, `localsbin/setSharePrivate.sh`, `localsbin/setSharePublic.sh`, `localsbin/setTimeMachineConfig.sh`, `localsbin/setTrustees.sh`, `localsbin/setUserRaidConfiguration.sh`, `localsbin/setWdLogAnalytics.sh`, `localsbin/settingsManager.sh`, `localsbin/share-param.sh`, `localsbin/shareFunc.sh`, `localsbin/smbReload.sh`, `localsbin/smbShare.sh`, `localsbin/smbShareAccess.sh`, `localsbin/storage_transfer_get_config.sh`, `localsbin/storage_transfer_set_config.sh`, `localsbin/storage_transfer_start_now.sh`, `localsbin/updateFirmwareFromFile.sh`, `localsbin/updateFirmwareToLatest.sh`, `localsbin/updateNasUpnpDevice.sh`, `localsbin/urlEncode.sh`, `localsbin/userDataRAIDMonitor.sh`, `localsbin/userRaidConfiguration.sh`, `localsbin/userRaidConversionStatus.sh`, `localsbin/userRaidPartitionsStatus.sh`, `localsbin/userRaidStatus.sh`, `localsbin/usrPwdExists.sh`, `localsbin/usrPwdHash.sh`, `localsbin/vol_uuid_change.sh`, `localsbin/watchTemp.sh`, `localsbin/wdAutoMountBridge.php`, `localsbin/wdAutoMountUdevHandler.pm`, `localsbin/wdLogUploader.sh`, `localsbin/wdStatus.sh`, `localsbin/wdmc_rescan_volume.py`, `localsbin/wipeFactoryRestore.sh`, `script/802_3az.sh`, `script/alert_led.sh`, `script/allow_all_hdd.sh`, `script/apache`, `script/auto_clear_recycle_bin.sh`, `script/avahi_restart`, `script/before_system_ready.sh`, `script/bonding.sh`, `script/cgroupfs-mount`, `script/cgroupfs-umount`, `script/cgrplimit.sh`, `script/change_config_setting.sh`, `script/chk_fw_ver.sh`, `script/cnt_analytics.sh`, `script/compare_image.sh`, `script/default.script`, `script/deleteDeviceInfo.sh`, `script/dhcp6c.sh`, `script/do_printer_ups.sh`, `script/drive_sleep.sh`, `script/expire.sh`, `script/ext4_lazy_init.sh`, `script/fast_du.sh`, `script/fix_wd_config.sh`, `script/fw_update_chk.sh`, `script/fw_upgrade`, `script/getHddWhiteList.sh`, `script/getIPv6Address.sh`, `script/getLogDebug.sh`, `script/get_device_type.sh`, `script/get_parent_info.sh`, `script/get_service_url.sh`, `script/get_suffix_product.sh`, `script/hardware_init.sh`, `script/hd_standby.sh`, `script/hotPlug.sh`, `script/immediately_shutdown.sh`, `script/info.sh`, `script/init_dir.sh`, `script/inode_growth.sh`, `script/install_twonky.sh`, `script/ip.sh`, `script/iptables_install.sh`, `script/ipv6.sh`, `script/ipv6_install.sh`, `script/isEnhancedLoggingEnabled.sh`, `script/itunes.sh`, `script/kill_process.sh`, `script/kill_running_process`, `script/language.sh`, `script/lltd.sh`, `script/load_default`, `script/load_module`, `script/log_copy.sh`, `script/log_upload_freq.sh`, `script/logrotate_post.sh`, `script/maild`, `script/make_auth.sh`, `script/md0.sh`, `script/md_sync_speed.sh`, `script/media_analytics.sh`, `script/mnotify.sh`, `script/modPhpTimeZone.sh`, `script/modify_alert_email_config.sh`, `script/monit.sh`, `script/monit_logcrash.sh`, `script/mount_config.sh`, `script/nfs`, `script/php-fpm.sh`, `script/phy_link_led.sh`, `script/portforwarding.sh`, `script/post_fwinst.sh`, `script/pp_fwinst_cmd.sh`, `script/pre_fwinst.sh`, `script/pre_usb.sh`, `script/raidsync`, `script/rc.init.sh`, `script/rc.messagebus`, `script/remote_access.sh`, `script/reset_cloud_info.sh`, `script/rsyncmd.sh`, `script/rsyslog`, `script/rt_script.sh`, `script/run_wget`, `script/safe_mode.sh`, `script/samba_tmpfs.sh`, `script/sata_power.sh`, `script/save_alert_email_config.sh`, `script/set_ddns`, `script/set_jumbo_frame.sh`, `script/set_pip.php`, `script/shutdown.sh`, `script/smb`, `script/swapup`, `script/sync`, `script/sysinfo_update.sh`, `script/system_init`, `script/tec_check.sh`, `script/tunl_broker.sh`, `script/umount.sh`, `script/umount_config.sh`, `script/umount_dev.sh`, `script/unload_usb_storage_driver.sh`, `script/untar_backupfile.sh`, `script/update_image.sh`, `script/update_timezone.sh`, `script/update_usb_volume_database.sh`, `script/upnpnas.sh`, `script/ups_action.sh`, `script/upssched-cmd`, `script/usb_power.sh`, `script/vlan.sh`, `script/volume_stop.sh`, `script/wakehd.sh`, `script/wd_crontab.sh`, `script/zcip.script`, `script/zip_system_log.sh`, `ext_script/nasAdmin.sh`, `ext_script/otaclient.sh`, `ext_script/restsdk.sh`, `default/config.xml`, `default/dhcp6c.conf`, `default/dhcp6c.conf.bond0`, `default/dhcp6c.conf.egiga0`, `default/dhcp6c.conf.egiga1`, `default/gogoc.conf`, `default/group`, `default/hdd_white_list.xml`, `default/hosts`, `default/iconv_table`, `default/mail_event_conf.xml`, `default/mycl_id`, `default/passwd`, `default/resolv.conf`, `default/routeap.conf`, `default/s3.conf`, `default/shadow`, `default/smbpasswd`, `default/sms_conf.xml`, `default/snmpd.conf`, `default/udhcpd.conf`, `default/udhcpd.conf.def`, `default/user.log`, `default/wdlog.conf`, `cloud/cloud.conf`, `cloud/firmware.conf`, `cloud/m2m.conf`, `usr/local/bin/wdlog`, `lib/libwdhw.so.1`, `lib/libxmldbc.so`, `usr/sbin/xmldb`, `usr/bin/upnp_nas_device`, `files/MyCloudEX2Ultra.ico`, `files/WDMyCloudMirror.ico`, `files/backup_config_hd`, `files/backup_config_module`, `files/backup_config_mtd`, `files/backup_config_usb`, `files/build_type.txt`, `files/ca-certificates.crt`, `files/codepage`, `files/debug.xml`, `files/dhcp6c-script`, `files/iconv_table`, `files/linux.sh`, `files/lpd.conf`, `files/lpd.perms`, `files/mediatype.spec`, `files/mke2fs.conf`, `files/model`, `files/nasAdmin.toml`, `files/ntp_url.txt`, `files/openssl.cnf`, `files/project_features`, `files/proxy.toml`, `files/reset_default_reserve_file.txt`, `files/static_crond_list`, `files/syslog_process_class`, `files/syslog_process_class.oldlogformat`, `files/syslog_rotate.conf`, `files/upnpNas_conf_MyCloudEX2Ultra.xml`, `files/upnpNas_conf_WDMyCloudMirror.xml`, `web/pages/function/abgne-minwt_selectmenu.js`, `web/pages/function/active_directory.js`, `web/pages/function/app_menu.js`, `web/pages/function/appsDiag.js`, `web/pages/function/base64.js`, `web/pages/function/batch_user.js`, `web/pages/function/button.js`, `web/pages/function/date_format.js`, `web/pages/function/ddns.js`, `web/pages/function/device.js`, `web/pages/function/device_active.js`, `web/pages/function/dfs.js`, `web/pages/function/diag.js`, `web/pages/function/diagnostics.js`, `web/pages/function/diagnosticsDiag.js`, `web/pages/function/disk_mgmt.js`, `web/pages/function/dlna.js`, `web/pages/function/dlna_diag.js`, `web/pages/function/eula.js`, `web/pages/function/ftp.js`, `web/pages/function/function.js`, `web/pages/function/fw.js`, `web/pages/function/fw_select.js`, `web/pages/function/general.js`, `web/pages/function/groups.js`, `web/pages/function/hd_ve.js`, `web/pages/function/hd_ve_diag.js`, `web/pages/function/home.js`, `web/pages/function/homeDiag.js`, `web/pages/function/home_usb.js`, `web/pages/function/init.js`, `web/pages/function/input.js`, `web/pages/function/ip.js`, `web/pages/function/ipDiag.js`, `web/pages/function/ipv6.js`, `web/pages/function/ipv6Diag.js`, `web/pages/function/iscsi.js`, `web/pages/function/iso_create.js`, `web/pages/function/iso_mount.js`, `web/pages/function/language.js`, `web/pages/function/lltd.js`, `web/pages/function/network_ups.js`, `web/pages/function/nfs_service.js`, `web/pages/function/notification.js`, `web/pages/function/port.js`, `web/pages/function/portforwarding.js`, `web/pages/function/power_mgr.js`, `web/pages/function/quota.js`, `web/pages/function/raid.js`, `web/pages/function/raid_create_diag.js`, `web/pages/function/raid_define.js`, `web/pages/function/raid_diag.js`, `web/pages/function/raid_reformat_diag.js`, `web/pages/function/raid_remain_diag.js`, `web/pages/function/recycle_bin.js`, `web/pages/function/reg_device.js`, `web/pages/function/remote.js`, `web/pages/function/share.js`, `web/pages/function/sms.js`, `web/pages/function/snmp.js`, `web/pages/function/snmp_v3.js`, `web/pages/function/snmp_v3_diag.js`, `web/pages/function/sub_menu.js`, `web/pages/function/switch.js`, `web/pages/function/system.js`, `web/pages/function/time.js`, `web/pages/function/time_machine.js`, `web/pages/function/tooltip.js`, `web/pages/function/users.js`, `web/pages/function/vv.js`, `web/pages/function/vv_diag.js`, `web/pages/function/wd_ajax.js`, `web/pages/function/web_idle_timeout.js`, `web/pages/function/web_security.js`, `web/pages/php/chk_vv_sharename.php`, `web/pages/php/cloud.php`, `web/pages/php/folder_tree.php`, `web/pages/php/getADInfo.php`, `web/pages/php/modUserName.php`, `web/pages/php/noHDD.php`, `web/pages/php/phpWD.php`, `web/pages/php/reg_device.php`, `web/pages/php/remoteBackups.php`, `web/pages/php/sdownload.php`, `web/pages/php/upload.php`, `web/pages/php/users.php`, `web/pages/restAPI/device_registration.php`, `web/pages/restAPI/restAPI.php`, `web/pages/setting/adsDiag.html`, `web/pages/setting/dfsDiag.html`, `web/pages/setting/diagnostics.html`, `web/pages/setting/diagnostics_diag.html`, `web/pages/setting/firmware.html`, `web/pages/setting/ftp_Diag.html`, `web/pages/setting/fwDiag.html`, `web/pages/setting/general.php`, `web/pages/setting/hdsleep_diag.html`, `web/pages/setting/isoCreateDiag.html`, `web/pages/setting/isomountDiag.html`, `web/pages/setting/network.php`, `web/pages/setting/notification_diag.html`, `web/pages/setting/notifications.html`, `web/pages/setting/ntp_diag.html`, `web/pages/setting/oled_diag.html`, `web/pages/setting/power_diag.html`, `web/pages/setting/recycle_bin.php`, `web/pages/setting/setting.html`, `web/pages/setting/snmpDiag.html`, `web/pages/setting/sshDiag.html`, `web/pages/setting/ups_Diag.html`, `web/pages/storage/disk_mgmt.html`, `web/pages/storage/hd_ve.html`, `web/pages/storage/hd_ve_diag.html`, `web/pages/storage/iscsi.html`, `web/pages/storage/iscsiDiag.html`, `web/pages/storage/iscsiDiag_lun.html`, `web/pages/storage/raid.php`, `web/pages/storage/raid_cgi.php`, `web/pages/storage/raid_create_diag.html`, `web/pages/storage/raid_diag.html`, `web/pages/storage/raid_remain_diag.html`, `web/pages/storage/storage.html`, `web/pages/storage/virtual_vol.html`, `web/pages/storage/virtual_vol_diag.html`, `web/pages/lib/language.php`, `web/pages/lib/login_checker.php`, `web/pages/addons/app.php`, `web/pages/addons/app_store.php`, `web/pages/addons/jqueryFileTree.php`, `web/pages/addons/safepoints.php`, `web/pages/addons/safepoints_api.php`
- Version basis: default/config.xml <sw_ver_1>5.28.105</sw_ver_1> and <sw_ver_2>5.28.105.0409.2024</sw_ver_2>; file name WDMyCloudEX2Ultra_5.28.105_prod.bin; WD proprietary NAS management stack (CGI binaries, wd/usr/sbin tools, shell scripts, web UI PHP/JS, libxmldbc/xmldb)

### wd-nasadmin @ 5.28.105  (vendor, executable, confidence high)
- Files: `usr/sbin/nasAdmin`, `ext_script/nasAdmin.sh`
- Version basis: Go program github.com/wdc-csbu/gza/gzago/cmd/nasAdmin (buildinfo path), packaged in firmware 5.28.105

### wd-restsdk @ 5.28.105  (vendor, executable, confidence high)
- Files: `restsdk/bin/restsdk-server`, `restsdk/bin/restsdk-serverd`, `restsdk/etc/restsdk-server.toml`, `ext_script/restsdk.sh`, `web/pages/restSDK/cloud.js`
- Version basis: Go program github.com/wdc-csbu/restsdk (buildinfo), WD REST SDK media/cloud server, packaged in firmware 5.28.105

### wd-otaclient @ 5.28.105  (vendor, executable, confidence high)
- Files: `otaclient/bin/otaclient`, `otaclient/bin/otaclientd`, `otaclient/etc/otaclient.toml`, `ext_script/otaclient.sh`
- Version basis: Go program github.com/wdc-csbu/otaclient (buildinfo), WD OTA update client, packaged in firmware 5.28.105

### wd-thermal-management @ not stated in image  (vendor, executable, confidence medium)
- Files: `opt/wd/bin/wdtms`, `opt/wd/lib/libthermal_management.so.1`, `opt/wd/lib/libthermal_service.so.1`, `opt/wd/lib/libsprite_alert_interface.so.1`, `opt/wd/lib/libsprite_command_alert_interface.so.1`, `opt/wd/lib/libsprite_hwlib_fan_controller.so.1`, `opt/wd/lib/libsprite_syslog_alert_interface.so.1`, `opt/wd/lib/libredhawk_hwlib_temperature_source.so.1`, `opt/wd/include/thermal_management.h`, `opt/wd/version/thermal_service`, `opt/wd/version/yellowstone_enclosure`, `opt/wd/sbin/send_pending_shutdown.sh`
- Version basis: opt/wd thermal management service (wdtms, libthermal_service, libsprite_*, libredhawk_*); no release string

### wd-ramdisk-tools @ not stated in image  (vendor, executable, confidence medium)
- Files: `ramfs/sbin/ifconfig2`, `ramfs/usr/sbin/chk_image`, `ramfs/usr/sbin/linkfile`, `ramfs/usr/sbin/memory_rw`, `ramfs/usr/sbin/hotPlug.sh`, `ramfs/usr/bin/nandfirstgood`, `ramfs/etc/rc.sh`, `ramfs/etc/inittab`
- Version basis: ramdisk WD helper programs and init scripts (chk_image, linkfile, memory_rw, nandfirstgood, rc.sh)
