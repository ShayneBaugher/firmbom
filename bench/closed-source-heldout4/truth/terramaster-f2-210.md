# Ground truth: terramaster-f2-210

- Product: TerraMaster F2-210 / F4-210 NAS (Realtek RTD1296, ARM64 Cortex-A53), TOS 4.2.07 ARM update package
- Layout: TOS_A1.0_Update_ARM4.2_4.2.07_2012241608_2012241608.bz2 is (despite the .bz2 name) a single xz stream (128,077,288 bytes) holding a 359,321,600-byte POSIX tar of the TOS root file system overlay: 7897 regular files, 1218 symlinks, top-level metadata files (version 'TOS3_A1.0_4.2.07', .kerneltype, low_version, kill/check lists) and an 'install' updater. The tar carries an OpenWrt Chaos Calmer 15.05.1 (r48422, target rtd1295/nas_spi, glibc 2.19) user land from the Realtek RTD1295/1296 SDK with an opkg database of 455 packages (usr/lib/opkg/info), TerraMaster's own programs and web UI (vendor PHP under usr/@appweb is encrypted), and two nested 15.5 MB recovery/kernel images tmp/firmware_1g.img and tmp/firmware_2g.img (LZMA boot logo at 0, FDT at 0x1b0000, LZMA arm64 Linux 4.4.18 Image at 0x1c0000, xz newc cpio initramfs at 0x940000). Paths are relative to the tar root.
- Download: https://dl.terra-master.com/cn/TOS_A1.0_Update_ARM4.2_4.2.07_2012241608_2012241608.bz2 (128,077,288 bytes, SHA-256 7c14cd98dd069bd32f07724834d2c37a06bbd7cdd5bb8d12ce4309ceae6bf129)
- Scope: every regular file of the update tar was considered; the two nested recovery images (tmp/firmware_1g.img, tmp/firmware_2g.img) are counted only for the Linux kernel they carry, their initramfs packages repeat the main opkg set. mnt/bootdev/php7-all.tar is a fallback copy of php/nginx/dbus files that also exist unpacked.

Summary: 230 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### terramaster-tos @ 4.2.07  (vendor, program, confidence high)
- Files: `install`, `sbin/nasips`, `sbin/getmodel`, `sbin/getspn`, `usr/sbin/role`, `usr/sbin/dgconsole`, `usr/sbin/desh`, `usr/sbin/ter_cp`, `usr/sbin/ter_md5`, `usr/sbin/absolute_safe_unlocker`, `usr/bin/ter_unzip`, `usr/bin/terplay`, `usr/bin/redishd`, `usr/bin/isexpired`, `usr/bin/ecryptfs-tools`, `usr/lib/php/php_terra_master.so`, `etc/init.d/nas/mkbase`, `etc/init.d/nas/func_common`, `usr/www/version`, `usr/www/js/netset.js`, `usr/www/js/lib/go-token.wasm`, `usr/@appweb/usr/www/Enter.php`, `usr/@appweb/usr/www/include/class/core.class.php`, `version`, `.kerneltype`, `usr/bin/iscsitool`, `lib/modules/4.4.18-g8bcbd8a-dirty/led_drv_rtd1296.ko`, `usr/bin/msgcenter`, `sbin/regcloud`, `sbin/rsyncset`, `sbin/svrcfg-all`, `sbin/key-client`, `bin/rsswatcher`, `sbin/ter_cname`, `sbin/mkbase`, `sbin/key-server`, `sbin/masksum`, `sbin/chnet`, `sbin/snmpdset`, `usr/bin/ledtest`, `usr/bin/tosconf`
- Version basis: tar root 'version' = 'TOS3_A1.0_4.2.07'; .kerneltype '{"kernel":"ARM4.2","model":"A1.0","version":"4.2.07"}'; usr/www/version 'TOS3_A1.0_4.2.07'; file name TOS_A1.0_Update_ARM4.2_4.2.07; TerraMaster programs not in any upstream project (nasips, role, dgconsole, regcloud, msgcenter, tmtools, tos_ioctl, tosconf, iscsitool, php_terra_master.so, encrypted PHP web UI under usr/@appweb, etc/init.d/nas scripts); 7 opkg packages under the vendor licence/paths (iscsitool, kmod-tos_led, msg-server, regcloud, tmtools, tos_ioctl, tosconf ...)

### gcc @ 4.9.4  (third-party, shared-library, confidence high)
- Files: `lib/libgcc_s.so.1`, `usr/lib/libstdc++.so.6.0.20`
- Version basis: usr/lib/opkg/info/libgcc.control and libstdcpp.control 'Version: 4.9-linaro-1'; ELF comments 'GCC: (OpenWrt/Linaro GCC 4.9-2015.06 r48422) 4.9.4'; libstdc++.so.6.0.20

### acl @ 20160519  (third-party, program, confidence high)
- Files: `usr/bin/getfacl`, `usr/bin/setfacl`, `usr/bin/chacl`, `usr/lib/libacl.so.1.1.2253`
- Version basis: usr/lib/opkg/info/acl.control 'Version: 20160519-1' (Source: realtek/packages/utils/acl; packages acl libacl)

### alsa-lib @ 1.0.28  (third-party, program, confidence high)
- Files: `usr/lib/libasound.so.2.0.0`
- Version basis: usr/lib/opkg/info/alsa-lib.control 'Version: 1.0.28-1' (Source: realtek/packages/libs/alsa-lib; packages alsa-lib)

### apache-httpd @ 2.4.29  (third-party, shared-library, confidence high)
- Files: `usr/modules/mod_authn_dbm.so`, `usr/modules/mod_ext_filter.so`, `usr/modules/mod_remoteip.so`, `usr/modules/mod_mpm_event.so`, `usr/lib/httpd.exp`, `usr/modules/mod_actions.so`, `usr/modules/mod_reqtimeout.so`, `usr/modules/mod_watchdog.so`, `usr/modules/mod_charset_lite.so`, `usr/modules/mod_proxy_ajp.so`, `usr/modules/mod_substitute.so`, `usr/modules/mod_negotiation.so`
- Version basis: usr/lib/opkg/info/apache.control 'Version: 2.4.29-2' (Source: realtek/packages/net/apache; packages apache)

### attr @ 20160302  (third-party, program, confidence high)
- Files: `usr/bin/attr`, `usr/bin/setfattr`, `lib/upgrade/keep.d/attr`, `usr/bin/getfattr`, `usr/lib/libattr.so.1.1.2448`
- Version basis: usr/lib/opkg/info/attr.control 'Version: 20160302-1' (Source: realtek/packages/utils/attr; packages attr libattr)

### avahi @ 0.6.31  (third-party, program, confidence high)
- Files: `usr/sbin/avahi-autoipd`, `usr/sbin/avahi-daemon`, `usr/sbin/avahi-dnsconfd`, `usr/bin/avahi-browse`, `usr/bin/avahi-publish-service`, `usr/bin/avahi-resolve`, `usr/bin/avahi-resolve-address`, `usr/bin/avahi-set-host-name`, `usr/bin/avahi-browse-domains`, `usr/bin/avahi-resolve-host-name`, `usr/bin/avahi-publish`, `usr/bin/avahi-publish-address`
- Version basis: usr/lib/opkg/info/avahi-autoipd.control 'Version: 0.6.31-12' (Source: realtek/packages/libs/avahi; packages avahi-autoipd avahi-daemon-service-http avahi-daemon-service-ssh avahi-dbus-daemon avahi-dnsconfd avahi-utils libavahi-client libavahi-dbus-support)

### e2fsprogs @ 1.44.1  (third-party, program, confidence high)
- Files: `usr/sbin/badblocks`, `usr/bin/chattr`, `usr/sbin/e2label`, `usr/sbin/e2fsck`, `usr/sbin/mke2fs`, `usr/lib/libe2p.so.2.3`, `usr/lib/libcom_err.so.0.0`, `usr/lib/libext2fs.so.2.4`, `usr/lib/libss.so.2.0`, `usr/sbin/resize2fs`
- Version basis: usr/lib/opkg/info/badblocks.control 'Version: 1.44.1-1' (Source: package/utils/e2fsprogs; packages badblocks chattr e2fsprogs libcomerr libext2fs libss resize2fs)

### openwrt @ 15.05.1  (third-party, image, confidence high)
- Files: `bin/config_generate`, `lib/preinit/10_sysinfo`, `lib/preinit/70_initramfs_test`, `lib/preinit/10_indicate_preinit`, `sbin/powerkey`, `sbin/sysupgrade`, `lib/preinit/99_10_run_init`, `lib/preinit/50_indicate_regular_preinit`, `sbin/fsck.ufsd`, `lib/preinit/10_indicate_failsafe`, `lib/preinit/80_mount_root`, `sbin/hotplug-call`
- Version basis: etc/openwrt_release 'DISTRIB_RELEASE=Chaos Calmer', 'DISTRIB_REVISION=r48422', 'DISTRIB_DESCRIPTION=OpenWrt Chaos Calmer 15.05.1', target rtd1295/nas_spi; etc/openwrt_version '15.05.1'; usr/lib/opkg/info/base-files.control 'Version: 157.2-r48422'; ELF comments 'OpenWrt/Linaro GCC 4.9-2015.06 r48422'

### bash @ 4.3.42  (third-party, program, confidence high)
- Files: `bin/bash`
- Version basis: usr/lib/opkg/info/bash.control 'Version: 4.3.42-1' (Source: realtek/packages/utils/bash; packages bash)

### util-linux @ 2.28  (third-party, program, confidence high)
- Files: `usr/lib/libblkid.so.1.1.0`, `usr/lib/libuuid.so.1.3.0`, `sbin/blockdev`, `usr/sbin/blkid`, `usr/bin/lsblk`, `usr/bin/fallocate`, `usr/bin/nsenter`
- Version basis: usr/lib/opkg/info/blkid.control etc. 'Version: 2.28-1'; 'util-linux 2.28' in blockdev, blkid, lsblk, fallocate (fallocate is outside the opkg lists)

### fstools @ 2016-01-10-96415afecef35766332067f4205ef3b2c7561d21  (third-party, program, confidence high)
- Files: `lib/libblkid-tiny.so`, `sbin/block`, `sbin/mount_root`, `sbin/jffs2reset`, `sbin/snapshot_tool`, `lib/libfstools.so`, `sbin/snapshot`
- Version basis: usr/lib/opkg/info/block-mount.control 'Version: 2016-01-10-96415afecef35766332067f4205ef3b2c7561d21' (Source: package/system/fstools; packages block-mount fstools)

### btrfs-progs @ 4.7.2  (third-party, program, confidence high)
- Files: `usr/lib/libbtrfs.so.0.1`, `usr/bin/btrfs-image`, `usr/bin/btrfs-zero-log`, `usr/bin/btrfs-map-logical`, `usr/bin/fsck.btrfs`, `usr/bin/btrfs-show-super`, `usr/bin/mkfs.btrfs`, `usr/lib/libbtrfs.so`, `usr/bin/btrfs-debug-tree`, `usr/bin/btrfstune`, `usr/bin/btrfs-find-root`, `usr/lib/libbtrfs.so.0`
- Version basis: usr/lib/opkg/info/btrfs-progs.control 'Version: 4.7.2-1' (Source: realtek/packages/utils/btrfs-progs; packages btrfs-progs)

### busybox @ 1.23.2  (third-party, program, confidence high)
- Files: `bin/busybox`, `usr/sbin/ntpd-hotplug`, `bin/ls`
- Version basis: usr/lib/opkg/info/busybox.control 'Version: 1.23.2-1' (Source: package/utils/busybox; packages busybox); bin/busybox 'BusyBox v1.23.2 (2019-11-27 12:50:58 CST)'

### bzip2 @ 1.0.6  (third-party, program, confidence high)
- Files: `usr/bin/bzip2`, `usr/lib/libbz2.so.1.0.6`
- Version basis: usr/lib/opkg/info/bzip2.control 'Version: 1.0.6-2' (Source: package/utils/bzip2; packages bzip2 libbz2)

### ca-certificates @ 20150426  (third-party, data, confidence high)
- Files: `etc/ssl/certs/Deutsche_Telekom_Root_CA_2.crt`, `etc/ssl/certs/TeliaSonera_Root_CA_v1.crt`, `etc/ssl/certs/NetLock_Qualified_=Class_QA=_Root.crt`, `etc/ssl/certs/China_Internet_Network_Information_Center_EV_Certificates_Root.crt`, `etc/ssl/certs/SecureTrust_CA.crt`, `etc/ssl/certs/AddTrust_External_Root.crt`, `etc/ssl/certs/Camerfirma_Chambers_of_Commerce_Root.crt`, `etc/ssl/certs/DST_Root_CA_X3.crt`, `etc/ssl/certs/Certum_Trusted_Network_CA.crt`, `etc/ssl/certs/Security_Communication_EV_RootCA1.crt`, `etc/ssl/certs/EBG_Elektronik_Sertifika_Hizmet_Sağlayıcısı.crt`, `etc/ssl/certs/Staat_der_Nederlanden_EV_Root_CA.crt`
- Version basis: usr/lib/opkg/info/ca-certificates.control 'Version: 20150426' (Source: package/system/ca-certificates; packages ca-certificates)

### confuse @ 3.2  (third-party, program, confidence high)
- Files: `usr/lib/libconfuse.so.1.1.0`
- Version basis: usr/lib/opkg/info/confuse.control 'Version: 3.2-1' (Source: realtek/packages/libs/confuse; packages confuse)

### coreutils @ 8.23  (third-party, program, confidence high)
- Files: `usr/bin/base64`, `usr/bin/date`, `usr/bin/nproc`
- Version basis: usr/lib/opkg/info/coreutils-base64.control 'Version: 8.23-2' (Source: realtek/packages/utils/coreutils; packages coreutils-base64 coreutils-date coreutils-nproc coreutils)

### curl @ 7.57.0  (third-party, program, confidence high)
- Files: `usr/lib/libcurl.so.4.5.0`, `usr/bin/ter_curl`
- Version basis: usr/lib/opkg/info/curl.control 'Version: 7.57.0-3.2'; usr/lib/libcurl.so.4.5.0 'libcurl/7.57.0'; usr/bin/ter_curl (renamed curl tool) 'curl 7.57.0 (aarch64-openwrt-linux-gnu)'

### dbus @ 1.12.10  (third-party, program, confidence high)
- Files: `usr/bin/dbus-launch.real`, `usr/bin/dbus-uuidgen`, `usr/bin/dbus-daemon`, `usr/bin/dbus-cleanup-sockets`, `usr/bin/dbus-launch`, `usr/lib/dbus-daemon-launch-helper`, `usr/lib/libdbus-1.so.3.19.8`
- Version basis: usr/lib/opkg/info/dbus.control 'Version: 1.12.10-1' (Source: package/utils/dbus; packages dbus libdbus)

### dosfstools @ 3.0.28  (third-party, program, confidence high)
- Files: `usr/sbin/fsck.fat`, `usr/sbin/mkfs.fat`
- Version basis: usr/lib/opkg/info/dosfsck.control 'Version: 3.0.28-1' (Source: realtek/packages/utils/dosfstools; packages dosfsck mkdosfs)

### ecryptfs-utils @ 106  (third-party, program, confidence high)
- Files: `usr/bin/ecryptfs-unwrap-passphrase`, `usr/bin/ecryptfs-verify`, `sbin/mount.ecryptfs_private`, `sbin/umount.ecryptfs_private`, `usr/bin/ecryptfs-setup-private`, `usr/bin/ecryptfs-stat`, `usr/bin/ecryptfs-rewrap-passphrase`, `usr/bin/ecryptfs-umount-private`, `usr/bin/ecryptfs-add-passphrase`, `usr/bin/ecryptfs-setup-swap`, `usr/bin/ecryptfs-recover-private`, `sbin/umount.ecryptfs`
- Version basis: usr/lib/opkg/info/ecryptfs-utils.control 'Version: 106-2' (Source: realtek/realtek/ecryptfs-utils; packages ecryptfs-utils libecryptfs)

### email @ not stated in image  (third-party, program, confidence medium)
- Files: `usr/bin/email`
- Version basis: usr/bin/email credits 'Dean Jones' (eMail command line SMTP client); usr/lib/opkg/info/email.control 'Version: 1.1-1' is a vendor packaging number, no release stated in the binary

### ethtool @ 3.18  (third-party, program, confidence high)
- Files: `usr/sbin/ethtool`
- Version basis: usr/lib/opkg/info/ethtool.control 'Version: 3.18-1' (Source: realtek/packages/net/ethtool; packages ethtool)

### exfat-utils @ 1.2.6  (third-party, program, confidence high)
- Files: `usr/sbin/exfatlabel`, `usr/sbin/exfatfsck`, `usr/sbin/mkexfatfs`
- Version basis: usr/sbin/mkexfatfs '1.2.6'; opkg exfat-utils.control 'Version: 1.1-1' (vendor packaging number)

### ffmpeg @ 3.2.4  (third-party, program, confidence high)
- Files: `usr/bin/ffmpeg`, `usr/bin/ffplay`, `usr/bin/ffprobe`, `usr/lib/libavresample.so.3.1.0`, `usr/lib/libswresample.so.2.3.100`, `usr/lib/libavutil.so.55.34.101`, `usr/lib/libswscale.so.4.2.100`, `usr/lib/libavcodec.so.57.64.101`, `usr/lib/libavdevice.so.57.1.100`, `usr/lib/libpostproc.so.54.1.100`, `usr/lib/libavfilter.so.6.65.100`, `usr/lib/libavformat.so.57.56.101`
- Version basis: usr/lib/opkg/info/ffmpeg.control 'Version: 3.2.4-1' (Source: realtek/packages/multimedia/ffmpeg; packages ffmpeg ffplay ffprobe libffmpeg-full)

### file @ 5.25  (third-party, program, confidence high)
- Files: `usr/bin/file`, `usr/lib/libmagic.so.1.0.0`, `usr/lib/libmagic.so.1`
- Version basis: usr/lib/opkg/info/file.control 'Version: 5.25-1' (Source: realtek/packages/libs/file; packages file libmagic)

### flashcache @ 3.1.1  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.4.18-g8bcbd8a-dirty/flashcache.ko`, `sbin/flashcache_create`, `sbin/flashcache_load`, `sbin/flashcache_destroy`
- Version basis: flashcache.ko strings 'flashcache-3.1.1' and source paths 'flashcache-20181119/flashcache_main.c'; opkg kmod-flashcache 'Version: 4.4.18+20181119-1', flashcache-util 'Version: 20181119-1'

### fontconfig @ 2.6.0  (third-party, shared-library, confidence high)
- Files: `usr/bin/fc-cache`, `usr/bin/fc-match`, `usr/lib/libfontconfig.so.1.3.0`, `usr/bin/fc-cat`, `usr/bin/fc-list`
- Version basis: usr/lib/opkg/info/fontconfig.control 'Version: 2.6.0-2' (Source: realtek/xorg/fontconfig; packages fontconfig)

### gettext @ 0.19.6  (third-party, shared-library, confidence high)
- Files: `usr/bin/gettextize`, `usr/bin/gettext`, `usr/lib/libintl.so.8.1.4`
- Version basis: usr/lib/opkg/info/gettext-tools.control 'Version: 0.19.6-2' (Source: package/libs/gettext-full; packages gettext-tools libintl-full)

### giflib @ 5.1.4  (third-party, program, confidence high)
- Files: `usr/lib/libgif.so.7.0.0`
- Version basis: usr/lib/opkg/info/giflib.control 'Version: 5.1.4-1' (Source: package/utils/giflib; packages giflib)

### glib @ 2.43.4  (third-party, shared-library, confidence high)
- Files: `usr/lib/libgio-2.0.so.0.4304.0`, `usr/lib/libgmodule-2.0.so.0.4304.0`, `usr/lib/libglib-2.0.so.0.4304.0`, `usr/lib/libgthread-2.0.so.0.4304.0`, `usr/lib/libgobject-2.0.so.0.4304.0`
- Version basis: usr/lib/opkg/info/glib2.control 'Version: 2.43.4-1' (Source: realtek/packages/libs/glib2; packages glib2)

### gst-plugins-base @ 1.6.4  (third-party, shared-library, confidence high)
- Files: `usr/lib/gstreamer-1.0/libgstalsa.so`, `usr/lib/gstreamer-1.0/libgstapp.so`, `usr/lib/gstreamer-1.0/libgstaudioconvert.so`, `usr/lib/gstreamer-1.0/libgstaudiorate.so`, `usr/lib/gstreamer-1.0/libgstaudioresample.so`, `usr/lib/gstreamer-1.0/libgstaudiotestsrc.so`, `usr/lib/gstreamer-1.0/libgstgio.so`, `usr/lib/gstreamer-1.0/libgstogg.so`, `usr/lib/gstreamer-1.0/libgstplayback.so`, `usr/lib/gstreamer-1.0/libgsttcp.so`, `usr/lib/gstreamer-1.0/libgsttheora.so`, `usr/lib/gstreamer-1.0/libgsttypefindfunctions.so`
- Version basis: usr/lib/opkg/info/gst1-mod-alsa-rtk.control 'Version: 1.6.4-1' (Source: realtek/realtek/gst1-plugins-base-rtk; packages gst1-mod-alsa-rtk gst1-mod-app-rtk gst1-mod-audioconvert-rtk gst1-mod-audiorate-rtk gst1-mod-audioresample-rtk gst1-mod-audiotestsrc-rtk gst1-mod-gio-rtk gst1-mod-ogg-rtk)

### gst-omx @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/gstreamer-1.0/libgstomx.la`, `usr/lib/gstreamer-1.0/libgstomx.so`
- Version basis: usr/lib/gstreamer-1.0/libgstomx.so, etc/xdg/gstomx.conf; opkg gst1-omx-1-2.control 'Version: 1' (no release stated)

### gstreamer @ 1.6.4  (third-party, shared-library, confidence high)
- Files: `usr/bin/gst-inspect-1.0`, `usr/bin/gst-launch-1.0`, `usr/bin/gst-typefind-1.0`, `usr/lib/libgstcheck-1.0.so.0.604.0`, `usr/lib/libgstcontroller-1.0.so.0.604.0`, `usr/lib/libgstnet-1.0.so.0.604.0`, `usr/lib/libgstreamer-1.0.so.0.604.0`, `usr/lib/libgstbase-1.0.so.0.604.0`, `usr/lib/gstreamer-1.0/libgstcoreelements.so`, `usr/lib/gstreamer-1.0/gst-plugin-scanner`
- Version basis: usr/lib/opkg/info/gstreamer1-libs-rtk.control 'Version: 1.6.4-1' (Source: realtek/realtek/gstreamer1-rtk; packages gstreamer1-libs-rtk gstreamer1-rtk gstreamer1-utils-rtk libgst1check-rtk libgst1controller-rtk libgst1net-rtk libgstreamer1-rtk)

### hdparm @ 9.45  (third-party, program, confidence high)
- Files: `sbin/hdparm`
- Version basis: usr/lib/opkg/info/hdparm.control 'Version: 9.45-1' (Source: realtek/packages/utils/hdparm; packages hdparm)

### hostapd @ 2.6-devel  (third-party, program, confidence high)
- Files: `usr/sbin/hostapd_cli`, `usr/sbin/wpa_cli`, `usr/sbin/wpad`
- Version basis: usr/sbin/wpad 'hostapd v2.6-devel', 'wpa_supplicant v2.6-devel'; usr/lib/opkg/info/wpad.control 'Version: 2016-06-15-2'

### icu @ 63.1  (third-party, program, confidence high)
- Files: `usr/bin/gencnval`, `usr/bin/gencfu`, `usr/sbin/gensprep`, `usr/bin/genrb`, `usr/bin/makeconv`, `usr/sbin/gencmn`, `usr/bin/icu-config`, `usr/bin/genbrk`, `usr/bin/derb`, `usr/sbin/escapesrc`, `usr/bin/pkgdata`, `usr/bin/icuinfo`
- Version basis: usr/lib/opkg/info/icu-data-tools.control 'Version: 63.1-1' (Source: package/libs/icu; packages icu-data-tools icu-full-data icu)

### inadyn @ 2.7  (third-party, program, confidence medium)
- Files: `usr/sbin/inadyn`, `lib/upgrade/keep.d/inadyn`
- Version basis: usr/sbin/inadyn user agent 'inadyn/2.7 https://github.com/troglobit/inadyn'; usr/lib/opkg/info/inadyn.control 'Version: 2.3.1-1'

### inotify-tools @ 3.14  (third-party, program, confidence high)
- Files: `usr/bin/inotifywait`, `usr/bin/inotifywatch`, `usr/lib/libinotifytools.so.0`
- Version basis: usr/lib/opkg/info/inotify-tools.control 'Version: 3.14-1' (Source: realtek/realtek/inotify-tools; packages inotify-tools)

### iptables @ 1.4.21  (third-party, program, confidence high)
- Files: `usr/lib/iptables/libip6t_hbh.so`, `usr/lib/iptables/libip6t_mh.so`, `usr/lib/iptables/libip6t_ipv6header.so`, `usr/lib/iptables/libip6t_frag.so`, `usr/lib/iptables/libip6t_ah.so`, `usr/lib/iptables/libip6t_rt.so`, `usr/lib/iptables/libip6t_eui64.so`, `usr/lib/iptables/libip6t_SNPT.so`, `usr/lib/iptables/libip6t_DNPT.so`, `usr/lib/iptables/libxt_ipvs.so`, `usr/lib/iptables/libxt_pkttype.so`, `usr/lib/iptables/libxt_addrtype.so`
- Version basis: usr/lib/opkg/info/ip6tables-extra.control 'Version: 1.4.21-1' (Source: package/network/utils/iptables; packages ip6tables-extra ip6tables-mod-nat ip6tables iptables-mod-extra iptables-mod-nat-extra iptables libip4tc libip6tc)

### iperf3 @ 3.0.11  (third-party, program, confidence high)
- Files: `usr/bin/iperf3`
- Version basis: usr/lib/opkg/info/iperf3.control 'Version: 3.0.11-1' (Source: package/network/utils/iperf3; packages iperf3)

### scst @ 3.4.0-pre1  (third-party, kernel-module, confidence high)
- Files: `usr/sbin/iscsi-scstd`, `usr/sbin/iscsi-scst-adm`, `lib/modules/4.4.18-g8bcbd8a-dirty/scst.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/iscsi-scst.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/isert-scst.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/scst_vdisk.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/scst_disk.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/scst_user.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/scst_raid.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/scst_changer.ko`
- Version basis: scst.ko modinfo 'version=3.4.0-pre1', 'SCST version %s loaded'; iscsi-scst.ko 'version=3.4.0-pre1'; usr/sbin/iscsi-scstd '3.4.0-pre1_36f1f3cf0'; opkg iscsi-scst.control 'Version: 1.1-1' (vendor packaging number)

### iw @ 4.3  (third-party, program, confidence high)
- Files: `usr/sbin/iw`
- Version basis: usr/lib/opkg/info/iw.control 'Version: 4.3-1' (Source: package/network/utils/iw; packages iw)

### jansson @ 2.7  (third-party, program, confidence high)
- Files: `usr/lib/libjansson.so.4.7.0`
- Version basis: usr/lib/opkg/info/jansson.control 'Version: 2.7-1' (Source: realtek/packages/libs/jansson; packages jansson)

### libubox @ 2016-11-29-77a629375d7387a33a59509d9d751a8798134cab  (third-party, program, confidence high)
- Files: `usr/bin/jshn`, `lib/libblobmsg_json.so`, `lib/libjson_script.so`, `lib/libubox.so`
- Version basis: usr/lib/opkg/info/jshn.control 'Version: 2016-11-29-77a629375d7387a33a59509d9d751a8798134cab' (Source: package/libs/libubox; packages jshn libblobmsg-json libjson-script libubox)

### jsonfilter @ 2014-06-19-cdc760c58077f44fc40adbbe41e1556a67c1b9a9  (third-party, program, confidence high)
- Files: `usr/bin/jsonfilter`
- Version basis: usr/lib/opkg/info/jsonfilter.control 'Version: 2014-06-19-cdc760c58077f44fc40adbbe41e1556a67c1b9a9' (Source: package/utils/jsonfilter; packages jsonfilter)

### linux @ 4.4.18  (third-party, kernel, confidence high)
- Files: `tmp/firmware_1g.img`, `tmp/firmware_2g.img`, `lib/modules/4.4.18-g8bcbd8a-dirty/ip_tables.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/nf_nat.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/x_tables.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/xt_iprange.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/libiscsi.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/iscsi_tcp.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/hfsplus.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/isofs.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/ip_vs.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/veth.ko`, `root/.kernel`
- Version basis: 'Linux version 4.4.18-g8bcbd8a-dirty (root@developer) (gcc version 4.9.4 (OpenWrt/Linaro GCC 4.9-2015.06 r48422)) #1328 SMP Mon Aug 31 2020' in the LZMA arm64 Image at 0x1c0000 of tmp/firmware_1g.img (#1327 in firmware_2g.img); vermagic '4.4.18-g8bcbd8a-dirty SMP mod_unload aarch64' in lib/modules; root/.kernel '4.4.18-g8bcbd8a-dirty'; opkg kernel.control 'Version: 4.4.18-1-34bdb3d0...' (Realtek RTD129x SDK kernel)

### linux-backports @ 2017-11-01  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.4.18-g8bcbd8a-dirty/cfg80211.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/mac80211.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/compat.ko`, `lib/modules/4.4.18-g8bcbd8a-dirty/lib80211.ko`
- Version basis: usr/lib/opkg/info/kmod-cfg80211.control 'Version: 4.4.18+2017-11-01-4' (Source: package/kernel/mac80211); 8812au.ko modinfo 'backported from Linux (wt-2017-11-01-0-gfe248fc2c180) using backports v4.14-rc2-1-31-g86cf0e5d'

### cryptodev-linux @ 1.9  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.4.18-g8bcbd8a-dirty/cryptodev.ko`
- Version basis: usr/lib/opkg/info/kmod-cryptodev.control 'Version: 4.4.18+1.9.git-2017-05-29-rtd1295-1' (Source: realtek/packages/utils/cryptodev-linux; packages kmod-cryptodev)

### exfat-nofuse @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.4.18-g8bcbd8a-dirty/exfat.ko`
- Version basis: lib/modules/.../exfat.ko; opkg kmod-fs-exfat.control 'Version: 4.4.18+git-20181106-1' (git snapshot date, no release)

### krb5 @ 1.16.1  (third-party, program, confidence high)
- Files: `usr/bin/kdestroy`, `usr/bin/kvno`, `usr/bin/klist`, `usr/bin/ksu`, `usr/bin/kpasswd`, `usr/sbin/krb5-send-pr`, `usr/bin/kinit`, `usr/lib/libkrad.so.0.0`, `usr/lib/libkrb5.so.3.3`, `usr/lib/libkadm5clnt_mit.so.11.0`, `usr/lib/libgssrpc.so.4.2`, `usr/lib/krb5/plugins/kdb/db2.so`
- Version basis: usr/lib/opkg/info/krb5-client.control 'Version: 1.16.1-3' (Source: realtek/packages/net/krb5; packages krb5-client krb5-libs krb5-server)

### sdl2 @ 2.0.6  (third-party, shared-library, confidence high)
- Files: `usr/lib/libSDL2main.a`, `usr/lib/libSDL2.la`, `usr/lib/libSDL2_test.a`, `usr/lib/libSDL2main.la`, `usr/lib/libSDL2_test.la`, `usr/lib/libSDL2.a`, `usr/lib/libSDL2-2.0.so.0.6.0`
- Version basis: usr/lib/opkg/info/libSDL2.control 'Version: 2.0.6-1' (Source: package/libs/libSDL2; packages libSDL2)

### libantlr3c @ 3.2  (third-party, program, confidence high)
- Files: `usr/lib/libantlr3c.so`
- Version basis: usr/lib/opkg/info/libantlr3c.control 'Version: 3.2-1' (Source: realtek/packages/libs/libantlr3c; packages libantlr3c)

### apr @ 1.6.3  (third-party, program, confidence high)
- Files: `usr/lib/libapr-1.so.0.6.3`
- Version basis: usr/lib/opkg/info/libapr.control 'Version: 1.6.3-1' (Source: realtek/packages/libs/apr; packages libapr)

### apr-util @ 1.6.1  (third-party, program, confidence high)
- Files: `usr/lib/libaprutil-1.so.0.6.1`
- Version basis: usr/lib/opkg/info/libaprutil.control 'Version: 1.6.1-1' (Source: realtek/packages/libs/apr-util; packages libaprutil)

### libarchive @ 3.1.2  (third-party, program, confidence high)
- Files: `usr/lib/libarchive.so.13.1.2`
- Version basis: usr/lib/opkg/info/libarchive.control 'Version: 3.1.2-1' (Source: realtek/packages/libs/libarchive; packages libarchive)

### libass @ 0.10.2  (third-party, program, confidence high)
- Files: `usr/lib/libass.so.5.0.0`
- Version basis: usr/lib/opkg/info/libass.control 'Version: 0.10.2-1' (Source: package/libs/libass; packages libass)

### libbsd @ 0.3.0  (third-party, program, confidence high)
- Files: `lib/libbsd.so.0.3.0`
- Version basis: usr/lib/opkg/info/libbsd.control 'Version: 0.3.0-1' (Source: package/libs/libbsd; packages libbsd)

### glibc @ 2.19  (third-party, shared-library, confidence high)
- Files: `lib/libc-2.19.so`, `lib/ld-2.19.so`, `lib/libpthread-2.19.so`, `lib/librt-2.19.so`, `lib/libm-2.19.so`, `lib/libdl-2.19.so`, `lib/libresolv-2.19.so`, `lib/libcrypt-2.19.so`, `usr/bin/getent`, `usr/bin/getconf`
- Version basis: lib/libc-2.19.so 'GNU C Library (EGLIBC) stable release version 2.19'; usr/lib/opkg/info/libc.control 'Version: 2.19-1'; libc-bin.control 'Version: 2.19-1'

### libcap @ 2.25  (third-party, program, confidence high)
- Files: `usr/lib/libcap.so.2.25`
- Version basis: usr/lib/opkg/info/libcap.control 'Version: 2.25-1' (Source: realtek/packages/libs/libcap; packages libcap)

### wolfssl @ 3.8.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libwolfssl.so.3.1.0`
- Version basis: usr/lib/opkg/info/libcyassl.control 'Version: 3.8.0-2' (Source: package/libs/cyassl; packages libcyassl)

### libdaemon @ 0.14  (third-party, program, confidence high)
- Files: `usr/lib/libdaemon.so.0.5.0`
- Version basis: usr/lib/opkg/info/libdaemon.control 'Version: 0.14-5' (Source: realtek/packages/libs/libdaemon; packages libdaemon)

### berkeley-db @ 5.3.28  (third-party, shared-library, confidence high)
- Files: `usr/lib/libdb-5.3.so`
- Version basis: usr/lib/libdb-5.3.so 'Berkeley DB 5.3.28: (September  9, 2013)'; opkg libdb47.control 'Version: 5.3.28.4.NC-4.1'

### lvm2 @ 2.02.119  (third-party, program, confidence high)
- Files: `usr/lib/libdevmapper.so.1.02`, `sbin/dmsetup`, `sbin/lvm`
- Version basis: usr/lib/opkg/info/libdevmapper.control 'Version: 2.02.119-2' (Source: realtek/packages/utils/lvm2; packages libdevmapper lvm2)

### libevent @ 2.0.22  (third-party, shared-library, confidence high)
- Files: `usr/lib/libevent-2.0.so.5.1.10`, `usr/lib/libevent-1.4.so.2.2.1`, `usr/lib/libevent_core-1.4.so.2.2.1`, `usr/lib/libevent_extra-1.4.so.2.2.1`, `usr/lib/libevent2.1/libevent-2.1.so.5.0.0`
- Version basis: three libevent builds: usr/lib/opkg/info/libevent2.control 'Version: 2.0.22-1' (libevent-2.0.so.5.1.10), libevent.control 'Version: 1.4.15-1' (libevent-1.4.so.2.2.1), libevent2.1.control 'Version: 2.1.5-1' (libevent2.1/libevent-2.1.so.5.0.0)

### libexif @ 0.6.21  (third-party, program, confidence high)
- Files: `usr/lib/libexif.so.12.3.3`
- Version basis: usr/lib/opkg/info/libexif.control 'Version: 0.6.21-1' (Source: realtek/packages/libs/libexif; packages libexif)

### expat @ 2.2.4  (third-party, program, confidence high)
- Files: `usr/lib/libexpat.so.1.6.6`
- Version basis: usr/lib/opkg/info/libexpat.control 'Version: 2.2.4-3' (Source: realtek/packages/libs/expat; packages libexpat)

### libffi @ 3.0.13  (third-party, program, confidence high)
- Files: `usr/lib/libffi.so.6.0.1`
- Version basis: usr/lib/opkg/info/libffi.control 'Version: 3.0.13-1' (Source: realtek/packages/libs/libffi; packages libffi)

### flac @ 1.3.1  (third-party, program, confidence high)
- Files: `usr/lib/libFLAC.so.8.3.0`
- Version basis: usr/lib/opkg/info/libflac.control 'Version: 1.3.1-1' (Source: realtek/packages/libs/flac; packages libflac)

### freetype @ 2.5.5  (third-party, program, confidence high)
- Files: `usr/lib/libfreetype.so.6.11.4`
- Version basis: usr/lib/opkg/info/libfreetype.control 'Version: 2.5.5-1' (Source: realtek/packages/libs/freetype; packages libfreetype)

### fribidi @ 0.19.7  (third-party, shared-library, confidence high)
- Files: `usr/lib/libfribidi.so.0.3.6`
- Version basis: usr/lib/opkg/info/libfribidi.control 'Version: 0.19.7-1' (Source: package/libs/libfribidi; packages libfribidi)

### fuse @ 2.9.3  (third-party, program, confidence high)
- Files: `usr/lib/libulockmgr.so.1.0.1`, `usr/lib/libfuse.so.2.9.3`
- Version basis: usr/lib/opkg/info/libfuse.control 'Version: 2.9.3-2' (Source: package/utils/fuse; packages libfuse)

### libgcrypt @ 1.6.1  (third-party, program, confidence high)
- Files: `usr/lib/libgcrypt.so.20.0.1`
- Version basis: usr/lib/opkg/info/libgcrypt.control 'Version: 1.6.1-1' (Source: realtek/packages/libs/libgcrypt; packages libgcrypt)

### gdbm @ 1.11  (third-party, program, confidence high)
- Files: `usr/lib/libgdbm.so.4.0.0`
- Version basis: usr/lib/opkg/info/libgdbm.control 'Version: 1.11-1' (Source: realtek/packages/libs/gdbm; packages libgdbm)

### gmp @ 6.0.0  (third-party, program, confidence high)
- Files: `usr/lib/libgmp.so.10.2.0`
- Version basis: usr/lib/opkg/info/libgmp.control 'Version: 6.0.0-1' (Source: package/libs/gmp; packages libgmp)

### gnutls @ 3.4.8  (third-party, program, confidence high)
- Files: `usr/lib/libgnutls.so.30.6.0`
- Version basis: usr/lib/opkg/info/libgnutls.control 'Version: 3.4.8-1' (Source: realtek/packages/libs/gnutls; packages libgnutls)

### libgpg-error @ 1.12  (third-party, program, confidence high)
- Files: `usr/lib/libgpg-error.so.0.10.0`
- Version basis: usr/lib/opkg/info/libgpg-error.control 'Version: 1.12-1' (Source: realtek/packages/libs/libgpg-error; packages libgpg-error)

### libgssglue @ 0.4  (third-party, shared-library, confidence high)
- Files: `usr/lib/libgssglue.so.1.0.0`
- Version basis: usr/lib/opkg/info/libgssglue.control 'Version: 0.4-1' (Source: realtek/realtek/libgssglue; packages libgssglue)

### hiredis @ 0.14.0  (third-party, program, confidence high)
- Files: `usr/lib/libhiredis.so`
- Version basis: usr/lib/opkg/info/libhiredis.control 'Version: 0.14.0-2' (Source: package/libs/hiredis; packages libhiredis)

### libiconv @ 1.11.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libiconv.so.2.4.0`, `usr/lib/preloadable_libiconv.so`
- Version basis: usr/lib/opkg/info/libiconv-full.control 'Version: 1.11.1-1' (Source: package/libs/libiconv-full; packages libiconv-full)

### libid3tag @ 0.15.1b  (third-party, program, confidence high)
- Files: `usr/lib/libid3tag.so.0.3.0`
- Version basis: usr/lib/opkg/info/libid3tag.control 'Version: 0.15.1b-4' (Source: realtek/packages/libs/libid3tag; packages libid3tag)

### iwinfo @ 2016-01-25-e4aca3910dff532ed878d0ceaf1ab6e8ad7719bf  (third-party, program, confidence high)
- Files: `usr/lib/lua/iwinfo.so`, `usr/lib/libiwinfo.so`
- Version basis: usr/lib/opkg/info/libiwinfo-lua.control 'Version: 2016-01-25-e4aca3910dff532ed878d0ceaf1ab6e8ad7719bf' (Source: package/network/utils/iwinfo; packages libiwinfo-lua libiwinfo)

### libjpeg @ 9a  (third-party, program, confidence high)
- Files: `usr/lib/libjpeg.so.9.1.0`
- Version basis: usr/lib/opkg/info/libjpeg.control 'Version: 9a-1' (Source: realtek/packages/libs/libjpeg; packages libjpeg)

### json-c @ 0.12  (third-party, shared-library, confidence high)
- Files: `usr/lib/libjson-c.so.2.0.1`
- Version basis: usr/lib/opkg/info/libjson-c.control 'Version: 0.12-1' (Source: package/libs/libjson-c; packages libjson-c)

### keyutils @ 1.5.9  (third-party, shared-library, confidence high)
- Files: `usr/lib/libkeyutils.so.1.5`, `bin/keyctl`
- Version basis: usr/lib/opkg/info/libkeyutils.control 'Version: 1.5.9-1' (Source: package/network/services/samba4/keyutils; packages libkeyutils)

### libtool @ 2.4  (third-party, shared-library, confidence high)
- Files: `usr/lib/libltdl.so.7.3.0`
- Version basis: usr/lib/opkg/info/libltdl.control 'Version: 2.4-1' (Source: package/libs/libtool; packages libltdl)

### lua @ 5.1.5  (third-party, program, confidence high)
- Files: `usr/lib/liblua.so.5.1.5`, `usr/bin/lua`
- Version basis: usr/lib/opkg/info/liblua.control 'Version: 5.1.5-1' (Source: package/utils/lua; packages liblua lua)

### xz @ 5.2.1  (third-party, program, confidence high)
- Files: `usr/lib/liblzma.so.5.2.1`, `usr/bin/xz`
- Version basis: usr/lib/opkg/info/liblzma.control 'Version: 5.2.1-2' (Source: realtek/packages/utils/xz; packages liblzma xz-utils xz)

### lzo @ 2.08  (third-party, program, confidence high)
- Files: `usr/lib/liblzo2.so.2.0.0`
- Version basis: usr/lib/opkg/info/liblzo.control 'Version: 2.08-1' (Source: package/libs/lzo; packages liblzo)

### libmediainfo @ 0.7.97  (third-party, program, confidence high)
- Files: `usr/lib/libmediainfo.so.0.0.0`
- Version basis: usr/lib/opkg/info/libmediainfo.control 'Version: 0.7.97-1' (Source: realtek/realtek/libmediainfo; packages libmediainfo)

### miniupnpc @ 1.9  (third-party, program, confidence high)
- Files: `usr/lib/libminiupnpc.so.10`
- Version basis: usr/lib/opkg/info/libminiupnpc.control 'Version: 1.9-1' (Source: realtek/packages/net/miniupnpc; packages libminiupnpc)

### mysql @ 5.1.73  (third-party, shared-library, confidence high)
- Files: `usr/lib/libmysqlclient.so.16.0.0`
- Version basis: usr/lib/opkg/info/libmysqlclient.control 'Version: 5.1.73-1' (Source: realtek/packages/utils/mysql; packages libmysqlclient)

### libnatpmp @ 20140401  (third-party, program, confidence high)
- Files: `usr/lib/libnatpmp.so.1`
- Version basis: usr/lib/opkg/info/libnatpmp.control 'Version: 20140401-1' (Source: realtek/packages/libs/libnatpmp; packages libnatpmp)

### ncurses @ 5.9  (third-party, program, confidence high)
- Files: `usr/lib/libform.so.5.9`, `usr/lib/libpanel.so.5.9`, `usr/lib/libmenu.so.5.9`, `usr/lib/libncurses.so.5.9`
- Version basis: usr/lib/opkg/info/libncurses.control 'Version: 5.9-2' (Source: package/libs/ncurses; packages libncurses terminfo)

### net-snmp @ 5.4.4  (third-party, program, confidence high)
- Files: `usr/lib/libnetsnmpmibs.so.15.1.3`, `usr/lib/libnetsnmpagent.so.15.1.3`, `usr/lib/libnetsnmphelpers.so.15.1.3`, `usr/lib/libnetsnmp.so.15.1.3`, `usr/bin/snmpstatus`, `usr/bin/snmptrap`, `usr/bin/snmpset`, `usr/bin/snmpget`, `usr/bin/snmpwalk`, `usr/bin/snmptest`, `usr/sbin/snmpd`
- Version basis: usr/lib/opkg/info/libnetsnmp.control 'Version: 5.4.4-1' (Source: realtek/packages/net/net-snmp; packages libnetsnmp snmp-utils snmpd)

### nettle @ 3.1.1  (third-party, program, confidence high)
- Files: `usr/lib/libhogweed.so.4.1`, `usr/lib/libnettle.so.6.1`
- Version basis: usr/lib/opkg/info/libnettle.control 'Version: 3.1.1-1' (Source: package/libs/nettle; packages libnettle)

### libnl-tiny @ 0.1  (third-party, program, confidence high)
- Files: `usr/lib/libnl-tiny.so`
- Version basis: usr/lib/opkg/info/libnl-tiny.control 'Version: 0.1-4' (Source: package/libs/libnl-tiny; packages libnl-tiny)

### libogg @ 1.3.2  (third-party, program, confidence high)
- Files: `usr/lib/libogg.so.0.8.2`
- Version basis: usr/lib/opkg/info/libogg.control 'Version: 1.3.2-2' (Source: realtek/packages/libs/libogg; packages libogg)

### liboil @ 0.3.17  (third-party, program, confidence high)
- Files: `usr/lib/liboil-0.3.so.0.3.0`
- Version basis: usr/lib/opkg/info/liboil.control 'Version: 0.3.17-2' (Source: realtek/packages/libs/liboil; packages liboil)

### openldap @ 2.4.43  (third-party, program, confidence high)
- Files: `usr/lib/liblber-2.4.so.2.10.6`, `usr/lib/libldap-2.4.so.2.10.6`, `usr/lib/libldap_r-2.4.so.2.10.6`
- Version basis: usr/lib/opkg/info/libopenldap.control 'Version: 2.4.43-2' (Source: realtek/packages/libs/openldap; packages libopenldap)

### openssl @ 1.0.2j  (third-party, program, confidence high)
- Files: `usr/lib/libcrypto.so.1.0.0`, `usr/lib/libssl.so.1.0.0`, `usr/bin/openssl`
- Version basis: usr/lib/opkg/info/libopenssl.control 'Version: 1.0.2j-1' (Source: package/libs/openssl; packages libopenssl openssl-util); usr/lib/libcrypto.so.1.0.0 'OpenSSL 1.0.2j  26 Sep 2016'

### linux-pam @ 1.1.8  (third-party, shared-library, confidence high)
- Files: `lib/security/pam_rootok.so`, `usr/sbin/unix_chkpwd`, `lib/security/pam_nologin.so`, `lib/security/pam_echo.so`, `lib/security/pam_filter/upperLOWER`, `lib/security/pam_keyinit.so`, `lib/security/pam_mail.so`, `usr/sbin/unix_update`, `lib/libpamc.so.0.82.1`, `lib/security/pam_ftp.so`, `lib/libpam_misc.so.0.82.0`, `lib/security/pam_localuser.so`
- Version basis: usr/lib/opkg/info/libpam.control 'Version: 1.1.8-4' (Source: realtek/packages/libs/libpam; packages libpam)

### pcre @ 8.37  (third-party, program, confidence high)
- Files: `usr/lib/libpcre.so.1.2.5`, `usr/lib/libpcreposix.so.0.0.3`
- Version basis: usr/lib/opkg/info/libpcre.control 'Version: 8.37-2' (Source: realtek/packages/libs/pcre; packages libpcre)

### libplist @ 1.13  (third-party, program, confidence high)
- Files: `usr/lib/libplist.so.3.0.0`
- Version basis: usr/lib/opkg/info/libplist.control 'Version: 1.13-1' (Source: realtek/packages/libs/libplist; packages libplist)

### libpng @ 1.2.56  (third-party, program, confidence high)
- Files: `usr/lib/libpng12.so.0.56.0`, `usr/lib/libpng.so.3.56.0`
- Version basis: usr/lib/opkg/info/libpng.control 'Version: 1.2.56-1' (Source: realtek/packages/libs/libpng; packages libpng)

### polarssl @ 1.3.14  (third-party, program, confidence high)
- Files: `usr/lib/libmbedtls.so.1.3.14`
- Version basis: usr/lib/opkg/info/libpolarssl.control 'Version: 1.3.14-1' (Source: package/libs/polarssl; packages libpolarssl)

### popt @ 1.16  (third-party, program, confidence high)
- Files: `usr/lib/libpopt.so.0.0.0`
- Version basis: usr/lib/opkg/info/libpopt.control 'Version: 1.16-1' (Source: package/libs/popt; packages libpopt)

### postgresql @ 9.4.4  (third-party, shared-library, confidence high)
- Files: `usr/lib/libpq.so.5.7`
- Version basis: usr/lib/opkg/info/libpq.control 'Version: 9.4.4-1' (Source: realtek/packages/libs/postgresql; packages libpq)

### protobuf-c @ 1.2.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libprotobuf-c.so.1.0.0`
- Version basis: usr/lib/opkg/info/libprotobuf-c.control 'Version: v1.2.1' (Source: realtek/packages/libs/protobuf-c; packages libprotobuf-c)

### readline @ 6.3  (third-party, shared-library, confidence high)
- Files: `usr/lib/libhistory.so.6.3`, `usr/lib/libreadline.so.6.3`
- Version basis: usr/lib/opkg/info/libreadline.control 'Version: 6.3-1' (Source: package/libs/libreadline; packages libreadline)

### librpc @ 2015-11-04-a921e3ded051746f9f7cd5e5a312fb6771716aac  (third-party, program, confidence high)
- Files: `lib/librpc.so`
- Version basis: usr/lib/opkg/info/librpc.control 'Version: 2015-11-04-a921e3ded051746f9f7cd5e5a312fb6771716aac' (Source: package/libs/librpc; packages librpc)

### cyrus-sasl @ 2.1.26  (third-party, program, confidence high)
- Files: `usr/lib/libsasl2.so.3.0.0`, `usr/lib/sasl2/libanonymous.so.3.0.0`, `usr/lib/sasl2/libscram.so.3.0.0`, `usr/lib/sasl2/libdigestmd5.so.3.0.0`, `usr/lib/sasl2/libplain.so.3.0.0`, `usr/lib/sasl2/libcrammd5.so.3.0.0`
- Version basis: usr/lib/opkg/info/libsasl2.control 'Version: 2.1.26-3' (Source: realtek/packages/libs/cyrus-sasl; packages libsasl2)

### libsodium @ 1.0.12  (third-party, program, confidence high)
- Files: `usr/lib/libsodium.so.18.2.0`
- Version basis: usr/lib/opkg/info/libsodium.control 'Version: 1.0.12-1' (Source: realtek/packages/libs/libsodium; packages libsodium)

### sqlite @ 3.8.11.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libsqlite3.so.0.8.6`, `usr/bin/sqlite3`
- Version basis: usr/lib/libsqlite3.so.0.8.6 '3.8.11.1', source id '2015-07-29 20:00:57 cf538e2783e4'; opkg libsqlite3.control 'Version: 3081101-1'

### libtheora @ 1.1.1  (third-party, program, confidence high)
- Files: `usr/lib/libtheoradec.so.1.1.4`, `usr/lib/libtheoraenc.so.1.1.2`, `usr/lib/libtheora.so.0.3.10`
- Version basis: usr/lib/opkg/info/libtheora.control 'Version: 1.1.1-1' (Source: realtek/packages/libs/libtheora; packages libtheora)

### libtiff @ 4.0.3  (third-party, shared-library, confidence high)
- Files: `usr/lib/libtiff.so.5.2.0`, `usr/lib/libtiffxx.so.5.2.0`
- Version basis: usr/lib/opkg/info/libtiff.control 'Version: 4.0.3-4' (Source: realtek/packages/libs/tiff; packages libtiff libtiffxx)

### libtirpc @ 1.1.4  (third-party, program, confidence high)
- Files: `usr/lib/libtirpc.so.3.0.0`
- Version basis: usr/lib/opkg/info/libtirpc.control 'Version: 1.1.4-2' (Source: realtek/realtek/libtirpc; packages libtirpc)

### ubus @ 2016-07-02-053be7df871e05478284235732f8b0608089512f  (third-party, program, confidence high)
- Files: `usr/lib/lua/ubus.so`, `lib/libubus.so`, `bin/ubus`, `sbin/ubusd`
- Version basis: usr/lib/opkg/info/libubus-lua.control 'Version: 2016-07-02-053be7df871e05478284235732f8b0608089512f' (Source: package/system/ubus; packages libubus-lua libubus ubus ubusd)

### uci @ 2016-07-04.1  (third-party, program, confidence high)
- Files: `usr/lib/lua/uci.so`, `lib/libuci.so`, `sbin/uci`
- Version basis: usr/lib/opkg/info/libuci-lua.control 'Version: 2016-07-04.1-1' (Source: package/system/uci; packages libuci-lua libuci uci)

### libunistring @ 0.9.6  (third-party, program, confidence high)
- Files: `usr/lib/libunistring.so.2.0.0`
- Version basis: usr/lib/opkg/info/libunistring.control 'Version: 0.9.6-1' (Source: realtek/packages/libs/libunistring; packages libunistring)

### libupnp @ 1.6.19  (third-party, program, confidence high)
- Files: `usr/lib/libthreadutil.so.6.0.4`, `usr/lib/libupnp.so.6.3.3`, `usr/lib/libixml.so.2.0.8`
- Version basis: usr/lib/opkg/info/libupnp.control 'Version: 1.6.19-2' (Source: realtek/packages/libs/libupnp; packages libupnp)

### libusb @ 1.0.19  (third-party, program, confidence high)
- Files: `usr/lib/libusb-1.0.so.0.1.0`
- Version basis: usr/lib/opkg/info/libusb-1.0.control 'Version: 1.0.19-1' (Source: package/libs/libusb; packages libusb-1.0)

### libusb-compat @ 0.1.4  (third-party, program, confidence high)
- Files: `usr/lib/libusb-0.1.so.4.4.4`
- Version basis: usr/lib/opkg/info/libusb-compat.control 'Version: 0.1.4-1' (Source: package/libs/libusb-compat; packages libusb-compat)

### ustream-ssl @ 2015-07-09-c2d73c22618e8ee444e8d346695eca908ecb72d3  (third-party, program, confidence high)
- Files: `lib/libustream-ssl.so`
- Version basis: usr/lib/opkg/info/libustream-polarssl.control 'Version: 2015-07-09-c2d73c22618e8ee444e8d346695eca908ecb72d3' (Source: package/libs/ustream-ssl; packages libustream-polarssl)

### libvorbis @ 1.3.5  (third-party, program, confidence high)
- Files: `usr/lib/libvorbisenc.so.2.0.11`, `usr/lib/libvorbis.so.0.4.8`, `usr/lib/libvorbisfile.so.3.3.7`
- Version basis: usr/lib/opkg/info/libvorbis.control 'Version: 1.3.5-1' (Source: realtek/packages/libs/libvorbis; packages libvorbis)

### libwebsockets @ 1.3-chrome37-firefox30  (third-party, program, confidence high)
- Files: `usr/lib/libwebsockets.so.4.0.0`
- Version basis: usr/lib/opkg/info/libwebsockets-openssl.control 'Version: 1.3-chrome37-firefox30-1' (Source: realtek/packages/libs/libwebsockets; packages libwebsockets-openssl)

### tcp_wrappers @ 7.6  (third-party, shared-library, confidence high)
- Files: `usr/lib/libwrap.so.0.7.6`
- Version basis: usr/lib/opkg/info/libwrap.control 'Version: 7.6-1' (Source: realtek/packages/libs/tcp_wrappers; packages libwrap)

### libxml2 @ 2.9.4  (third-party, program, confidence high)
- Files: `usr/lib/libxml2.so.2.9.4`
- Version basis: usr/lib/opkg/info/libxml2.control 'Version: 2.9.4-1' (Source: realtek/packages/libs/libxml2; packages libxml2)

### libyaml @ 0.1.6  (third-party, shared-library, confidence high)
- Files: `usr/lib/libyaml-0.so.2.0.4`
- Version basis: usr/lib/opkg/info/libyaml.control 'Version: 0.1.6-1' (Source: realtek/packages/libs/yaml; packages libyaml)

### mdadm @ 3.2.5  (third-party, program, confidence high)
- Files: `sbin/mdadm`
- Version basis: usr/lib/opkg/info/mdadm.control 'Version: 3.2.5-1' (Source: package/utils/mdadm; packages mdadm)

### mediainfo @ 0.7.97  (third-party, program, confidence high)
- Files: `usr/bin/mediainfo`
- Version basis: usr/lib/opkg/info/mediainfo.control 'Version: 0.7.97-1' (Source: realtek/realtek/mediainfo; packages mediainfo)

### mtd @ not stated in image  (third-party, program, confidence medium)
- Files: `sbin/mtd`
- Version basis: usr/lib/opkg/info/mtd.control 'Version: 21' (OpenWrt package release, no upstream release)

### mxml @ 2.8  (third-party, program, confidence high)
- Files: `usr/lib/libmxml.so.1.5`
- Version basis: usr/lib/opkg/info/mxml.control 'Version: 2.8-1' (Source: realtek/packages/libs/mxml; packages mxml)

### netatalk @ 3.1.11  (third-party, program, confidence high)
- Files: `usr/sbin/netatalk`, `usr/lib/uams/uams_pam.so`, `usr/lib/libatalk.so.18.0.0`, `lib/upgrade/keep.d/netatalk`, `usr/lib/uams/uams_passwd.so`, `usr/lib/uams/uams_dhx_pam.so`, `usr/bin/dbd`, `usr/lib/uams/uams_dhx2_pam.so`, `usr/sbin/cnid_metad`, `usr/lib/uams/uams_randnum.so`, `usr/bin/afppasswd`, `usr/lib/uams/uams_dhx2_passwd.so`
- Version basis: usr/lib/opkg/info/netatalk.control 'Version: 3.1.11-3' (Source: realtek/packages/net/netatalk; packages netatalk)

### netifd @ 2016-12-09-edc15caac6c6d3b2d8ea17f98ecbaba81ba573dc  (third-party, program, confidence high)
- Files: `lib/netifd/dhcp.script`, `sbin/netifd`, `sbin/devstatus`, `sbin/ifstatus`, `sbin/ifup`
- Version basis: usr/lib/opkg/info/netifd.control 'Version: 2016-12-09-edc15caac6c6d3b2d8ea17f98ecbaba81ba573dc' (Source: package/network/config/netifd; packages netifd)

### nfs-utils @ 1.3.2  (third-party, program, confidence high)
- Files: `usr/sbin/rpc.mountd`, `usr/sbin/rpc.nfsd`, `usr/sbin/rpc.statd`, `usr/sbin/exportfs`, `usr/sbin/showmount`, `sbin/mount.nfs`, `usr/sbin/blkmapd`, `usr/sbin/rpc.idmapd`, `usr/sbin/nfsidmap`
- Version basis: usr/lib/opkg/info/nfs-utils.control 'Version: 1.3.2-2' (Source realtek/packages/net/nfs-kernel-server); usr/sbin/rpc.mountd '1.3.2'; blkmapd, rpc.idmapd, nfsidmap are outside the opkg lists

### nginx @ 1.16.1  (third-party, program, confidence high)
- Files: `usr/sbin/nginx`, `lib/upgrade/keep.d/nginx-ssl`
- Version basis: usr/lib/opkg/info/nginx-ssl.control 'Version: 1.16.1-1' (Source: realtek/packages/net/nginx; packages nginx-ssl)

### ntfs-3g @ 2014.2.15  (third-party, program, confidence high)
- Files: `usr/bin/ntfs-3g.secaudit`, `usr/bin/ntfs-3g.usermap`, `usr/bin/lowntfs-3g`, `usr/bin/ntfs-3g.probe`, `usr/lib/libntfs-3g.so.85.0.0`, `usr/bin/ntfs-3g`, `usr/bin/ntfsfix`, `usr/bin/ntfscluster`, `usr/sbin/ntfslabel`, `usr/sbin/ntfsclone`, `usr/sbin/ntfscp`, `usr/bin/ntfsinfo`
- Version basis: usr/lib/opkg/info/ntfs-3g-low.control 'Version: 2014.2.15-1-fuseext' (Source: realtek/packages/utils/ntfs-3g; packages ntfs-3g-low ntfs-3g-utils ntfs-3g ntfsprogs_ntfs-3g)

### ntp @ 4.2.8p5  (third-party, program, confidence high)
- Files: `usr/sbin/ntpdate`
- Version basis: usr/lib/opkg/info/ntpdate.control 'Version: 4.2.8p5-1' (Source: realtek/packages/net/ntpd; packages ntpdate)

### open-iscsi @ 2.0-876  (third-party, program, confidence high)
- Files: `usr/lib/libopeniscsiusr.so.0`, `usr/sbin/iscsi_discovery`, `usr/sbin/iscsid`, `usr/sbin/iscsiuio`, `usr/sbin/iscsi-gen-initiatorname`, `usr/lib/libopeniscsiusr.so`, `usr/sbin/iscsi_offload`, `usr/sbin/iscsi-iname`, `usr/sbin/iscsiadm`, `usr/lib/libopeniscsiusr.so.0.1.0`, `usr/sbin/iscsistart`
- Version basis: usr/sbin/iscsid and usr/sbin/iscsiadm '2.0-876'; opkg open-iscsi.control 'Version: 1.1-1' (vendor packaging number)

### open-isns @ 0.97  (third-party, program, confidence high)
- Files: `usr/sbin/isnssetup`, `usr/sbin/isnsdd`, `usr/sbin/isnsd`, `usr/lib/libisns.vers`, `usr/lib/libisns.a`, `usr/sbin/isnsadm`
- Version basis: usr/sbin/isnsd, usr/sbin/isnsadm '0.97'; opkg open-isns.control 'Version: 1.1-1' (vendor packaging number)

### realtek-rtd129x-multimedia-sdk @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libvp9.so`, `usr/lib/libRTKVOWriteback.so`, `usr/lib/libhwse_kylin.so`, `usr/lib/libRTKVoutUtil.so`, `usr/lib/libRTKOMX_OSAL_RTK.so`, `usr/lib/libhardware.so`, `usr/lib/libRTKSetupClass.so`, `usr/lib/libOMX.realtek.video.dec.so`, `usr/lib/libRTKAllocator.so`, `usr/lib/libRTK_lib.so`, `usr/lib/libOMX.realtek.video.dec.vp9.so`, `usr/lib/libOMX_Core.so`
- Version basis: Realtek RTD129x SDK binaries: opkg openmax ('Realtek OpenMAX libraries and various daemons', Version: 1), rtkMediaLib, supportlibs (librtkaenc, librtkplayer, librtktsmux), rtk-supplicant; libOMX.realtek.*, libRTK*; no release stated

### openssh @ 7.1p2  (third-party, program, confidence high)
- Files: `usr/bin/ssh-keyscan`, `usr/bin/ssh-agent`, `usr/bin/ssh-keysign`, `usr/bin/ssh-add`, `usr/bin/scp`, `usr/bin/ssh`, `usr/bin/ssh-keygen`, `usr/sbin/sshd`, `usr/bin/sftp`, `usr/lib/sftp-server`
- Version basis: usr/lib/opkg/info/openssh-client-utils.control 'Version: 7.1p2-1' (Source: realtek/packages/net/openssh; packages openssh-client-utils openssh-client openssh-keygen openssh-server-pam openssh-server openssh-sftp-client openssh-sftp-server); usr/sbin/sshd 'OpenSSH_7.1p2'

### opkg @ 9c97d5ecd795709c8584e972bfdf3aee3a5b846d  (third-party, program, confidence medium)
- Files: `lib/upgrade/keep.d/opkg`, `bin/opkg`, `usr/sbin/opkg-key`
- Version basis: usr/lib/opkg/info/opkg.control 'Version: 9c97d5ecd795709c8584e972bfdf3aee3a5b846d-9' (Source: package/system/opkg; packages opkg)

### parted @ 3.2  (third-party, program, confidence high)
- Files: `usr/lib/libparted.so.2.0.1`, `usr/sbin/parted`, `usr/sbin/partprobe`
- Version basis: usr/lib/opkg/info/parted.control 'Version: 3.2-1' (Source: realtek/realtek/parted; packages parted)

### php @ 7.2.11  (third-party, program, confidence high)
- Files: `usr/sbin/php`, `usr/sbin/php-fpm`, `usr/modules/libphp7.so`, `usr/lib/php/openssl.so`, `usr/lib/php/curl.so`, `usr/lib/php/mbstring.so`
- Version basis: usr/lib/opkg/info/php7-cli.control 'Version: 7.2.11-1'; usr/modules/libphp7.so 'php-7.2.11', 'PHP/7.2.11'

### procd @ 2016-07-29-2c9f5d4af1559b840c42f1443ede9f9fe809c58b  (third-party, program, confidence high)
- Files: `sbin/askfirst`, `sbin/procd`, `lib/libsetlbf.so`, `sbin/udevtrigger`, `sbin/reload_config`, `sbin/init`
- Version basis: usr/lib/opkg/info/procd.control 'Version: 2016-07-29-2c9f5d4af1559b840c42f1443ede9f9fe809c58b' (Source: package/system/procd; packages procd)

### procps-ng @ 3.3.12  (third-party, program, confidence high)
- Files: `bin/top`, `usr/lib/libprocps.so.6.0.0`, `bin/kill`, `bin/pidof`, `bin/ps`
- Version basis: usr/lib/opkg/info/procps.control 'Version: 3.3.12-1' (Source: realtek/packages/utils/procps; packages procps)

### python @ 2.7.9  (third-party, program, confidence high)
- Files: `usr/lib/python2.7/linecache.py`, `usr/lib/python2.7/_sysconfigdata.py`, `usr/lib/python2.7/abc.py`, `usr/lib/python2.7/UserDict.py`, `usr/lib/python2.7/_abcoll.py`, `usr/lib/python2.7/sysconfig.py`, `usr/lib/python2.7/copy_reg.py`, `usr/lib/python2.7/warnings.py`, `usr/lib/python2.7/types.py`, `usr/lib/libpython2.7.so.1.0`, `usr/lib/python2.7/genericpath.py`, `usr/bin/python2.7`
- Version basis: usr/lib/opkg/info/python-base.control 'Version: 2.7.9-7' (Source: realtek/packages/lang/python; packages python-base python-codecs python-compiler python-ctypes python-db python-decimal python-distutils python-email)

### pyyaml @ 3.11  (third-party, program, confidence high)
- Files: `usr/lib/python2.7/site-packages/yaml/loader.py`, `usr/lib/python2.7/site-packages/yaml/scanner.py`, `usr/lib/python2.7/site-packages/yaml/events.py`, `usr/lib/python2.7/site-packages/yaml/constructor.py`, `usr/lib/python2.7/site-packages/yaml/tokens.py`, `usr/lib/python2.7/site-packages/yaml/representer.py`, `usr/lib/python2.7/site-packages/yaml/reader.py`, `usr/lib/python2.7/site-packages/PyYAML-3.11-py2.7.egg-info`, `usr/lib/python2.7/site-packages/yaml/emitter.py`, `usr/lib/python2.7/site-packages/_yaml.so`, `usr/lib/python2.7/site-packages/yaml/error.py`, `usr/lib/python2.7/site-packages/yaml/dumper.py`
- Version basis: usr/lib/opkg/info/python-yaml.control 'Version: 3.11-1' (Source: realtek/packages/lang/python-yaml; packages python-yaml)

### quota @ 4.01  (third-party, program, confidence high)
- Files: `usr/bin/quota`, `usr/sbin/rpc.rquotad`, `usr/bin/quotasync`, `usr/sbin/convertquota`, `usr/sbin/setquota`, `usr/sbin/quotastats`, `usr/sbin/quotaon`, `usr/sbin/quot`, `usr/sbin/repquota`, `usr/sbin/warnquota`, `usr/sbin/edquota`, `usr/sbin/xqmstats`
- Version basis: usr/bin/quota 'Quota utilities version %s' with '4.01'; usr/sbin/rpc.rquotad '4.01'; opkg quota.control 'Version: 1.1-1' (vendor packaging number)

### rpcbind @ 0.2.3  (third-party, program, confidence high)
- Files: `usr/bin/rpcinfo`, `usr/bin/rpcbind`
- Version basis: usr/lib/opkg/info/rpcbind.control 'Version: 0.2.3-1' (Source: package/utils/rpcbind; packages rpcbind)

### rpcd @ 2016-06-30-23417e94d25570e6d62542bac46edd51e8e0243a  (third-party, program, confidence high)
- Files: `sbin/rpcd`
- Version basis: usr/lib/opkg/info/rpcd.control 'Version: 2016-06-30-23417e94d25570e6d62542bac46edd51e8e0243a' (Source: package/system/rpcd; packages rpcd)

### rsync @ 3.0.8  (third-party, program, confidence high)
- Files: `usr/bin/rsync`
- Version basis: usr/lib/opkg/info/rsync.control 'Version: 3.0.8-2' (Source: realtek/packages/net/rsync; packages rsync rsyncd)

### samba @ 4.4.13  (third-party, program, confidence high)
- Files: `usr/sbin/samba4_multicall`, `etc/samba/smb.conf.template`
- Version basis: usr/lib/opkg/info/samba4-server.control 'Version: 4.4.13-1'; usr/sbin/samba4_multicall build paths '.../samba-4.4.13/source3'

### shadow @ 4.2.1  (third-party, program, confidence high)
- Files: `usr/bin/chage`, `usr/sbin/groupadd`, `usr/sbin/groupdel`, `usr/sbin/groupmod`, `usr/bin/groups`, `usr/bin/passwd`, `usr/bin/su`, `usr/sbin/useradd`, `usr/sbin/userdel`, `usr/sbin/usermod`
- Version basis: usr/lib/opkg/info/shadow-chage.control 'Version: 4.2.1-4' (Source: realtek/packages/utils/shadow; packages shadow-chage shadow-common shadow-groupadd shadow-groupdel shadow-groupmod shadow-groups shadow-passwd shadow-su)

### smartmontools @ 6.6  (third-party, program, confidence high)
- Files: `usr/sbin/smartd`, `usr/sbin/smartctl`
- Version basis: usr/lib/opkg/info/smartd.control 'Version: 6.6-1' (Source: realtek/packages/utils/smartmontools; packages smartd smartmontools)

### smbftpd @ 2.7  (third-party, program, confidence high)
- Files: `usr/sbin/smbftpd-user`, `usr/sbin/smbftpd`
- Version basis: usr/sbin/smbftpd 'SmbFTPD Ver 2.7'; usr/lib/opkg/info/smbftp.control 'Version: 167' (vendor build number)

### strace @ 4.8  (third-party, program, confidence high)
- Files: `usr/bin/strace`
- Version basis: usr/lib/opkg/info/strace.control 'Version: 4.8-1' (Source: package/devel/strace; packages strace)

### sysstat @ 11.1.5  (third-party, program, confidence high)
- Files: `usr/sbin/syscontrol`, `lib/upgrade/keep.d/syscontrol`, `usr/sbin/iniparse`
- Version basis: usr/sbin/syscontrol 'sysstat version %s', '11.1.5', 'Sebastien Godard (sysstat <at> orange.fr)'; usr/lib/opkg/info/syscontrol.control 'Version: 11.1.5-1' (sysstat renamed syscontrol)

### tar @ 1.29  (third-party, program, confidence high)
- Files: `usr/bin/tar`
- Version basis: usr/lib/opkg/info/tar.control 'Version: 1.29-3' (Source: realtek/packages/utils/tar; packages tar)

### triggerhappy @ 0.5.0  (third-party, program, confidence high)
- Files: `usr/sbin/th-cmd`, `usr/sbin/thd`
- Version basis: usr/lib/opkg/info/triggerhappy.control 'Version: 0.5.0-2' (Source: realtek/packages/utils/triggerhappy; packages triggerhappy)

### u-boot @ not stated in image  (third-party, program, confidence medium)
- Files: `usr/sbin/fw_printenv`
- Version basis: usr/sbin/fw_printenv (U-Boot environment tools); opkg u-boot64.control 'Das U-Boot', 'Version: 3655658-1' (a revision id, not a release)

### ubox @ 2016-07-19-aead2c0cbffdda9b46d74a998a4c6aeef423b21a  (third-party, program, confidence high)
- Files: `usr/bin/getrandom`, `lib/libvalidate.so`, `sbin/validate_data`, `sbin/kmodloader`
- Version basis: usr/lib/opkg/info/ubox.control 'Version: 2016-07-19-aead2c0cbffdda9b46d74a998a4c6aeef423b21a' (Source: package/system/ubox; packages ubox)

### uclibc++ @ 0.2.4  (third-party, program, confidence high)
- Files: `usr/lib/libuClibc++-0.2.4.so`
- Version basis: usr/lib/opkg/info/uclibcxx.control 'Version: 0.2.4-1' (Source: package/libs/uclibc++; packages uclibcxx)

### unixodbc @ 2.3.4  (third-party, program, confidence high)
- Files: `usr/lib/libodbc.so.2.0.0`, `usr/lib/libodbccr.so.2.0.0`, `usr/lib/libodbcinst.so.2.0.0`, `usr/lib/libnn.so.1.0.0`
- Version basis: usr/lib/opkg/info/unixodbc.control 'Version: 2.3.4-1' (Source: realtek/packages/libs/unixodbc; packages unixodbc)

### linux-igd @ not stated in image  (third-party, program, confidence medium)
- Files: `usr/sbin/upnpd`
- Version basis: usr/sbin/upnpd with etc/linuxigd/gatedesc.xml, gateconnSCPD.xml, gateicfgSCPD.xml (Linux UPnP Internet Gateway Device) linked to libupnp.so.6; opkg upnpd.control 'Version: 1.1-1' is a vendor packaging number

### usign @ 2015-05-08-cf8dcdb8a4e874c77f3e9a8e9b643e8c17b19131  (third-party, program, confidence high)
- Files: `usr/bin/usign`
- Version basis: usr/lib/opkg/info/usign.control 'Version: 2015-05-08-cf8dcdb8a4e874c77f3e9a8e9b643e8c17b19131' (Source: package/system/usign; packages usign)

### wget @ 1.17.1  (third-party, program, confidence high)
- Files: `usr/bin/wget-nossl`, `usr/bin/wget-ssl`
- Version basis: usr/lib/opkg/info/wget-nossl.control 'Version: 1.17.1-1' (Source: realtek/packages/net/wget; packages wget-nossl wget)

### wireless-regdb @ 2017-10-20-4343d359ed5e7404de8803a74df186457b26ab79  (third-party, data, confidence high)
- Files: `lib/firmware/regulatory.db`
- Version basis: usr/lib/opkg/info/wireless-regdb.control 'Version: 2017-10-20-4343d359ed5e7404de8803a74df186457b26ab79' (Source: package/firmware/wireless-regdb; packages wireless-regdb)

### wireless-tools @ 29  (third-party, program, confidence high)
- Files: `usr/sbin/iwconfig`
- Version basis: usr/lib/opkg/info/wireless-tools.control 'Version: 29-5' (Source: package/network/utils/wireless-tools; packages wireless-tools)

### wsdd @ 1.0  (third-party, program, confidence medium)
- Files: `usr/sbin/wsdd`
- Version basis: usr/lib/opkg/info/wsdd.control 'Version: 1.0-1' (Source: package/network/services/samba4/wsdd; packages wsdd)

### zenlib @ 0.7.97  (third-party, program, confidence high)
- Files: `usr/lib/libzen.so.0.0.0`
- Version basis: usr/lib/opkg/info/zenlib.control 'Version: 0.7.97-1' (Source: realtek/realtek/zenlib; packages zenlib)

### zlib @ 1.2.8  (third-party, program, confidence high)
- Files: `usr/lib/libz.so.1.2.8`
- Version basis: usr/lib/opkg/info/zlib.control 'Version: 1.2.8-1' (Source: package/libs/zlib; packages zlib)

### zlog @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libzlog.so.1.2`, `usr/lib/libzlog.a`
- Version basis: usr/lib/opkg/info/zlog.control 'Package: zlog', 'Description: zlog lib', 'Version: 1' (a package revision, not a release); SONAME libzlog.so.1.2

### tzdata @ 2016d  (third-party, data, confidence high)
- Files: `usr/share/zoneinfo/Africa/Banjul`, `usr/share/zoneinfo/Africa/Nairobi`, `usr/share/zoneinfo/Africa/Bamako`, `usr/share/zoneinfo/Africa/Lagos`, `usr/share/zoneinfo/Africa/Casablanca`, `usr/share/zoneinfo/Africa/Abidjan`, `usr/share/zoneinfo/Africa/Monrovia`, `usr/share/zoneinfo/Africa/Algiers`, `usr/share/zoneinfo/Africa/Mogadishu`, `usr/share/zoneinfo/Africa/Cairo`, `usr/share/zoneinfo/Africa/Windhoek`, `usr/share/zoneinfo/Africa/Ouagadougou`
- Version basis: usr/lib/opkg/info/zoneinfo-africa.control 'Version: 2016d-1' (Source: realtek/packages/utils/zoneinfo; packages zoneinfo-africa zoneinfo-asia zoneinfo-atlantic zoneinfo-australia-nz zoneinfo-core zoneinfo-europe zoneinfo-india zoneinfo-northamerica)

### realtek-rtl8812au @ v5.2.20.2_28373.20180619  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.4.18-g8bcbd8a-dirty/8812au.ko`
- Version basis: 8812au.ko modinfo 'version=v5.2.20.2_28373.20180619_v0.17_20181026'; opkg kmod-rtkwifiu-rtl8812au 'Realtek Compat Wifi Drivers (RTL8812A USB)'

### realtek-rtl8812bu @ v5.1.7_19346.20160909  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.4.18-g8bcbd8a-dirty/8812bu.ko`
- Version basis: 8812bu.ko modinfo 'version=v5.1.7_19346.20160909_beta_v0.4_20171213' (outside the opkg lists)

### arm-mali-midgard-kbase @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.4.18-g8bcbd8a-dirty/mali_kbase.ko`
- Version basis: mali_kbase.ko 'arm,mali-midgard', 'drivers/gpu/arm/midgard/mali_kbase_device.c'; no driver release (rXpY) stated

### redis @ 4.0.10  (third-party, executable, confidence high)
- Files: `usr/bin/redis-server`, `usr/bin/redis-cli`, `usr/bin/redis-benchmark`, `usr/bin/redis-check-aof`
- Version basis: usr/bin/redis-server 'redis_version' with '4.0.10', 'Redis server v='; not in the opkg database

### jemalloc @ 4.0.3  (third-party, static, confidence medium)
- Files: `usr/bin/redis-server`
- Version basis: usr/bin/redis-server 'jemalloc-4.0.3' (jemalloc bundled in redis)

### lua-cmsgpack @ 0.4.0  (third-party, static, confidence medium)
- Files: `usr/bin/redis-server`
- Version basis: usr/bin/redis-server 'lua-cmsgpack 0.4.0' (bundled in redis deps)

### phpredis @ 4.3.0  (third-party, shared-library, confidence medium)
- Files: `usr/lib/php/redis.so`
- Version basis: usr/lib/php/redis.so 'phpredis', '4.3.0'

### perl @ 5.20.2  (third-party, executable, confidence high)
- Files: `usr/bin/perl`, `usr/bin/perl5.20.2`, `usr/lib/libperl.so`, `usr/lib/perl5/5.20/strict.pm`
- Version basis: file name usr/bin/perl5.20.2; usr/lib/libperl.so 'v5.20.2', 'perl5/5.20'; not in the opkg database

### tcl @ 8.6.9  (third-party, shared-library, confidence high)
- Files: `usr/lib/libtcl8.6.so`, `usr/bin/tclsh8.6`, `usr/lib/tcl8.6/init.tcl`
- Version basis: usr/lib/libtcl8.6.so '8.6.9'; not in the opkg database

### expect @ 5.45.3  (third-party, shared-library, confidence high)
- Files: `usr/lib/libexpect5.45.3.so`, `usr/bin/expect`
- Version basis: usr/lib/libexpect5.45.3.so (file name with full version) and '5.45.3' string

### jq @ 1.6  (third-party, executable, confidence medium)
- Files: `usr/bin/jq`, `usr/lib/libjq.so.1.0.4`
- Version basis: usr/bin/jq version string '1.6'

### nut @ not stated in image  (third-party, executable, confidence high)
- Files: `usr/sbin/upsd`, `usr/sbin/upsmon`, `usr/sbin/upsdrvctl`, `usr/bin/upsc`, `usr/lib/libupsclient.so.4.0.0`, `usr/lib/libnutclient.so.0.0.0`, `lib/nut/usbhid-ups`, `lib/nut/blazer_usb`, `lib/nut/snmp-ups`
- Version basis: usr/sbin/upsd 'Network UPS Tools upsd %s - http://www.networkupstools.org'; 51 drivers in lib/nut; release not stated as a literal

### hddtemp @ 0.3-beta15  (third-party, executable, confidence high)
- Files: `usr/bin/hddtemp`
- Version basis: usr/bin/hddtemp '0.3-beta15', '0.3_beta15_e16aed6-4.6.aarch64'

### cpulimit @ 2.5  (third-party, executable, confidence medium)
- Files: `usr/sbin/cpulimit`
- Version basis: usr/sbin/cpulimit 'cpulimit-2.5-1.4.aarch64.debug'

### zip @ 3.0  (third-party, executable, confidence high)
- Files: `usr/bin/zip`
- Version basis: usr/bin/zip (Info-ZIP) '3.0'

### dpkg @ 1.18.10  (third-party, executable, confidence medium)
- Files: `sbin/start-stop-daemon`
- Version basis: sbin/start-stop-daemon 'start-stop-daemon %s for Debian', '1.18.10'

### go @ 1.10.1  (third-party, static, confidence high)
- Files: `usr/sbin/role`, `usr/bin/ecryptfs-tools`, `usr/sbin/dgconsole`, `usr/www/js/lib/go-token.wasm`
- Version basis: Go runtime/standard library linked into vendor programs: usr/sbin/role and usr/bin/ecryptfs-tools 'go1.10.1', usr/sbin/dgconsole 'go1.13', usr/www/js/lib/go-token.wasm 'go1.14.4'

### upx @ 3.95  (third-party, static, confidence medium)
- Files: `sbin/nasips`, `install`, `usr/sbin/desh`, `usr/bin/ter_unzip`, `usr/sbin/absolute_safe_unlocker`, `usr/bin/btrfsctl`
- Version basis: UPX decompression stub 'UPX 3.95' in packed executables sbin/nasips, install, usr/sbin/desh, usr/bin/ter_unzip, usr/sbin/absolute_safe_unlocker, usr/bin/btrfsctl

### seagate-ironwolf-health-management @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/bin/IHM`
- Version basis: usr/bin/IHM 'Seagate IRONWOLF device', 'Seagate SKYHAWK device', 'cid-nas-productlookup-api/1.0.0'; no product release stated

### tinyxml2 @ not stated in image  (third-party, static, confidence medium)
- Files: `usr/lib/libmediainfo.so.0.0.0`
- Version basis: usr/lib/libmediainfo.so.0.0.0 mangled symbols 'tinyxml210XMLElement', 'tinyxml211XMLDocument5Parse' (bundled in MediaInfoLib)

### libnfsidmap @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libnfsidmap.so.0.3.0`, `usr/lib/libnfsidmap/nsswitch.so`, `usr/lib/libnfsidmap/static.so`
- Version basis: usr/lib/libnfsidmap.so.0.3.0 'nfsidmap_plugin_init'; SONAME minor only, no release stated

### kodexplorer @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `usr/www/tos/static/js/main.js`, `usr/www/tos/static/js/app/src/explorer/main.js`, `usr/www/tos/static/js/lib/util.js`, `usr/@appweb/usr/www/tos/controller/explorer.class.php`
- Version basis: file manager web app: usr/www/tos/static/js/app/src/*/main.js 'KodExplorer', 'kalcaddle'; PHP side (usr/@appweb/usr/www/tos) is encrypted; main.js update check 'server_version = 3.01' is not the installed release

### phpexcel @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `usr/@appweb/usr/www/include/PHPExcel/PHPExcel.php`, `usr/@appweb/usr/www/include/PHPExcel/PHPExcel/IOFactory.php`
- Version basis: PHPExcel class tree under usr/@appweb/usr/www/include/PHPExcel (file contents encrypted, no version readable)

### adminer @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `usr/@appweb/usr/www/tos/lib/plugins/adminer/index.php`
- Version basis: KodExplorer plugin path tos/lib/plugins/adminer/index.php (encrypted)

### jquery @ 1.7.2  (third-party, web-asset, confidence high)
- Files: `usr/www/js/jquery.js`, `usr/www/tos/static/js/jquery.js`, `usr/www/wap/static/js/jquery.js`, `usr/www/tos/static/js/lib/jquery-lib.js`
- Version basis: usr/www/js/jquery.js '/*! jQuery v1.7.2'; usr/www/tos/static/js/jquery.js 'jQuery 1.8.0'; usr/www/wap/static/js/jquery.js 'jQuery v3.3.1'

### jquery-ui @ 1.10.2  (third-party, web-asset, confidence high)
- Files: `usr/www/js/jquery-ui.min.js`, `usr/www/css/jquery-ui.css`
- Version basis: usr/www/js/jquery-ui.min.js 'jQuery UI - v1.10.2'; usr/www/css/jquery-ui.css 'jQuery UI CSS Framework 1.8.9'

### vue @ 2.6.10  (third-party, web-asset, confidence high)
- Files: `usr/www/js/lib/vue.js`, `usr/www/js/lib/vue.min.js`, `usr/www/wap/static/js/vendor.78863c01394972a5ab9f.js`, `usr/www/wap/static/js/vendor.2f29610bc64d683811f8.js`
- Version basis: usr/www/js/lib/vue.js 'Vue.js v2.6.10'; js/lib/vue.min.js 'Vue.js v2.5.16'; wap vendor bundles 'Vue.js v2.6.12', 'Vue.js v2.5.21'

### vue-router @ 3.4.3  (third-party, web-asset, confidence high)
- Files: `usr/www/js/lib/vue-router.min.js`, `usr/www/wap/static/js/vendor.78863c01394972a5ab9f.js`
- Version basis: usr/www/js/lib/vue-router.min.js 'vue-router v3.4.3'; wap vendor bundles 'vue-router v3.0.2'

### vue-resource @ 1.5.0  (third-party, web-asset, confidence high)
- Files: `usr/www/js/lib/vue-resource.min.js`
- Version basis: 'vue-resource v1.5.0'

### axios @ 0.18.1  (third-party, web-asset, confidence high)
- Files: `usr/www/js/lib/axios.min.js`
- Version basis: 'axios v0.18.1'

### requirejs @ 2.1.11  (third-party, web-asset, confidence high)
- Files: `usr/www/js/lib/require.js`
- Version basis: 'RequireJS 2.1.11'

### my97-datepicker @ 4.8  (third-party, web-asset, confidence high)
- Files: `usr/www/js/MyDate/WdatePicker.js`, `usr/www/js/MyDate/calendar.js`
- Version basis: 'My97 DatePicker 4.8' (skin CSS says 4.7)

### plupload @ 2.1.0  (third-party, web-asset, confidence high)
- Files: `usr/www/js/plupload/plupload.full.min.js`, `usr/www/js/plupload/plupload.min.js`, `usr/www/js/plupload/moxie.js`, `usr/www/js/plupload/Moxie.swf`
- Version basis: plupload.full.min.js / plupload.min.js 'v2.1.0'; bundled mOxie 'v1.1.0' (moxie.js)

### cryptojs @ 3.1.2  (third-party, web-asset, confidence high)
- Files: `usr/www/js/jquery.js`
- Version basis: usr/www/js/jquery.js appended '/*CryptoJS v3.1.2*/'

### jquery-cookie @ 1.4.1  (third-party, web-asset, confidence high)
- Files: `usr/www/tos/static/js/lib/jquery-lib.js`, `usr/www/js/jquery.js`
- Version basis: tos/static/js/lib/jquery-lib.js 'jQuery Cookie Plugin v1.4.1'; js/jquery.js has an older unversioned '/*jquery cookie*/'

### jquery-form @ 4.2.2  (third-party, web-asset, confidence medium)
- Files: `usr/www/tos/static/js/lib/jquery-lib.js`
- Version basis: tos/static/js/lib/jquery-lib.js header 'version: 4.2.2', 'Requires jQuery v1.7.2 or later' (jQuery Form plugin)

### jquery-json @ 2.4.0  (third-party, web-asset, confidence high)
- Files: `usr/www/tos/static/js/lib/jquery-lib.js`
- Version basis: 'jQuery JSON plugin 2.4.0'

### jquery-lazyload @ 1.9.3  (third-party, web-asset, confidence high)
- Files: `usr/www/tos/static/js/lib/jquery-lib.js`
- Version basis: 'Lazy Load 1.9.3'

### artdialog @ 4.1.7  (third-party, web-asset, confidence high)
- Files: `usr/www/tos/static/js/lib/artDialog/jquery-artDialog.js`
- Version basis: 'artDialog 4.1.7'

### seajs @ 3.0.3  (third-party, web-asset, confidence high)
- Files: `usr/www/tos/static/js/lib/seajs/sea.js`
- Version basis: 'Sea.js 3.0.3'

### webuploader @ 0.1.5  (third-party, web-asset, confidence high)
- Files: `usr/www/tos/static/js/lib/webuploader/webuploader.js`, `usr/www/tos/static/js/lib/webuploader/webuploader-min.js`, `usr/www/tos/static/js/lib/webuploader/Uploader.swf`
- Version basis: 'WebUploader 0.1.5'

### ztree @ 3.5.29  (third-party, web-asset, confidence high)
- Files: `usr/www/tos/static/js/lib/ztree/js/ztree.js`
- Version basis: 'JQuery zTree core v3.5.29'

### bootstrap @ 3.0.3  (third-party, web-asset, confidence high)
- Files: `usr/www/tos/static/style/bootstrap.css`
- Version basis: 'Bootstrap v3.0.3' (with 'normalize.css v2.1.3')

### font-awesome @ 3.2.1  (third-party, web-asset, confidence high)
- Files: `usr/www/tos/static/style/font-awesome/css/font-awesome.css`
- Version basis: 'Font Awesome 3.2.1'

### video.js @ 7.0.5  (third-party, web-asset, confidence high)
- Files: `usr/www/tos/static/js/lib/videojs/videojs.js`
- Version basis: 'Video.js 7.0.5 <http://videojs.com/>'

### jquery-contextmenu @ 1.6.5  (third-party, web-asset, confidence medium)
- Files: `usr/www/tos/static/js/lib/contextMenu/jquery-contextMenu.js`
- Version basis: 'Version: 1.6.5'

### jquery-datetimepicker @ 2.1.9  (third-party, web-asset, confidence high)
- Files: `usr/www/tos/static/js/lib/jquery.datetimepicker/jquery.datetimepicker.js`
- Version basis: '@preserve jQuery DateTimePicker plugin v2.1.9' (bundles jquery-mousewheel 'Version: 3.1.3')

### layer @ 3.1.1  (third-party, web-asset, confidence high)
- Files: `usr/www/wap/static/layer/layer.js`, `usr/www/js/layer/layer.js`
- Version basis: wap/static/layer/layer.js 'v3.1.1'; js/layer/layer.js 'v: "3.0.1"'

### layui @ 2.4.3  (third-party, web-asset, confidence high)
- Files: `usr/www/wap/static/layui/layui.js`, `usr/www/wap/static/layui/layui.all.js`, `usr/www/wap/static/layui/css/layui.css`
- Version basis: 'v2.4.3'

### formselects @ 4.0.0.0910  (third-party, web-asset, confidence medium)
- Files: `usr/www/wap/static/layui/formSelects-v4.js`
- Version basis: formSelects-v4.js 'version: 4.0.0.0910'

### xm-select @ 1.0.4  (third-party, web-asset, confidence medium)
- Files: `usr/www/wap/static/layui/xm-select.js`
- Version basis: xm-select.js name 'xm-select', version '1.0.4'

### ace @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `usr/www/tos/static/js/lib/ace/emmet.min.js`, `usr/www/tos/static/js/lib/ace/src-min-noconflict/worker-xquery.js`
- Version basis: Ace editor tree tos/static/js/lib/ace/src-min-noconflict; no release stated

### emmet @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `usr/www/tos/static/js/lib/ace/emmet.min.js`
- Version basis: emmet.min.js (abbreviationParser, bundles underscore and string_score 0.1.10); no release stated

### noip2 @ 2.1.9  (third-party, executable, confidence high)
- Files: `sbin/noip`
- Version basis: sbin/noip (No-IP dynamic update client, shipped inside the vendor tmtools package) '2.1.9', 'noip2.c', '/etc/no-ip2.conf', 'dynupdate.no-ip.com'
