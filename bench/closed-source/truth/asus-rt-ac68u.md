# Ground truth: asus-rt-ac68u

Image: ASUSTeK RT-AC68U firmware 3.0.0.4.386_40558-gc48f410 (`unpack/asus-rt-ac68u/pkg/Firmware_Release/RT-AC68U_3.0.0.4_386_40558-gc48f410.trx`)

TRX v1: partition 0 = LZMA kernel (offset 0x1c), partition 1 = squashfs rootfs (0x19b7c8). Archive members are written as <archive>!/<member> (rom/*.ipk data.tar.gz contents, rom/asus_base_apps_arm.tgz). Coverage: 597 code objects (512 rootfs ELFs, 77 archive ELFs, kernel, 6 CFE blobs, 1 JAR) each owned by exactly one non-static component; static-embedded components additionally reference their host files.

Components: 130 third-party, 5 vendor.

| # | class | name | version | linkage | confidence |
|---|---|---|---|---|---|
| 1 | third-party | linux | 2.6.36.4 | kernel | high |
| 2 | third-party | broadcom-wl | 6.37.14.126 | kernel-module | high |
| 3 | third-party | broadcom-hnd | 6.37.14.126 | kernel-module | high |
| 4 | third-party | broadcom-cfe | 6.37.14.86 | firmware-blob | high |
| 5 | third-party | broadcom-cfe | 7.14.131.56 | firmware-blob | high |
| 6 | third-party | broadcom-cfe | 7.14.164.303 | firmware-blob | high |
| 7 | third-party | tuxera-ntfs | 3018.6.5.3 | kernel-module | high |
| 8 | third-party | tuxera-fat | 3015.1.29.5_1 | kernel-module | high |
| 9 | third-party | tuxera-hfsplus | 3017.6.20 | kernel-module | high |
| 10 | third-party | tuxera-ntfsprogs | 3017.7.18.13 | program | high |
| 11 | third-party | tuxera-fatprogs | 3014.9.11 | program | high |
| 12 | third-party | tuxera-hfsprogs | 3014.7.28 | program | high |
| 13 | third-party | trend-micro-dpi | — | kernel-module | high |
| 14 | third-party | busybox | 1.25.1 | program | high |
| 15 | third-party | uclibc | — | shared-lib | high |
| 16 | third-party | gcc | 4.5.3 | shared-lib | high |
| 17 | third-party | e2fsprogs | 1.42.13 | shared-lib | high |
| 18 | third-party | openssl | 1.1.1g | shared-lib | high |
| 19 | third-party | zlib | 1.2.5 | shared-lib | high |
| 20 | third-party | curl | 7.67.0 | shared-lib | high |
| 21 | third-party | dropbear | 2019.78 | program | high |
| 22 | third-party | dnsmasq | 2.81 | program | high |
| 23 | third-party | iptables | 1.4.12.2 | program | high |
| 24 | third-party | ebtables | 2.0.10-4 | program | high |
| 25 | third-party | iproute2 | ss111010 | program | high |
| 26 | third-party | bridge-utils | 1.0.6 | program | high |
| 27 | third-party | conntrack-tools | 1.4.5 | program | high |
| 28 | third-party | libnetfilter_conntrack | — | shared-lib | high |
| 29 | third-party | libnetfilter_cttimeout | — | shared-lib | high |
| 30 | third-party | libnfnetlink | — | shared-lib | high |
| 31 | third-party | libmnl | — | shared-lib | high |
| 32 | third-party | ppp | 2.4.7 | program | high |
| 33 | third-party | rp-pppoe | 3.11 | program | high |
| 34 | third-party | accel-pptp | 0.8.5 | program | high |
| 35 | third-party | rp-l2tp | 0.5-rtn | program | high |
| 36 | third-party | openvpn | 2.4.7 | program | high |
| 37 | third-party | openpam | — | shared-lib | high |
| 38 | third-party | lzo | 2.03 | shared-lib | high |
| 39 | third-party | lz4 | 1.8.3 | shared-lib | high |
| 40 | third-party | wpa_supplicant | 0.6.10 | program | high |
| 41 | third-party | quagga | 0.99.24 | program | high |
| 42 | third-party | igmpproxy | 0.1.2 | program | high |
| 43 | third-party | miniupnpd | 1.9 | program | high |
| 44 | third-party | lldpd | 0.9.8 | program | high |
| 45 | third-party | lltd | 1.2 | program | high |
| 46 | third-party | ez-ipupdate | 3.0.11b5 | program | high |
| 47 | third-party | ntpclient | — | program | high |
| 48 | third-party | odhcp6c | — | program | high |
| 49 | third-party | 6relayd | — | program | high |
| 50 | third-party | uqmi | — | program | high |
| 51 | third-party | usbmode | — | program | high |
| 52 | third-party | libubox | — | shared-lib | high |
| 53 | third-party | json-c | 0.12.1 | shared-lib | high |
| 54 | third-party | jansson | — | shared-lib | high |
| 55 | third-party | sqlite | 3.25.3 | shared-lib | high |
| 56 | third-party | pcre | 8.31 | shared-lib | high |
| 57 | third-party | libxml2 | 2.7.7 | shared-lib | high |
| 58 | third-party | libxml2 | 2.7.8 | shared-lib | high |
| 59 | third-party | expat | 2.0.1 | shared-lib | high |
| 60 | third-party | libevent | 2.0.21-stable | shared-lib | high |
| 61 | third-party | libevent | 2.0.20-stable | shared-lib | high |
| 62 | third-party | neon | 0.30.2 | shared-lib | high |
| 63 | third-party | libgcrypt | 1.5.1 | shared-lib | high |
| 64 | third-party | libgpg-error | — | shared-lib | high |
| 65 | third-party | netatalk | 3.0.5 | program | high |
| 66 | third-party | berkeley-db | 4.8.30 | shared-lib | high |
| 67 | third-party | samba | 3.5.8 | shared-lib | high |
| 68 | third-party | samba | 3.6.25 | program | high |
| 69 | third-party | vsftpd | 2.0.4 | program | high |
| 70 | third-party | wget | 1.20.1 | program | high |
| 71 | third-party | socat | 1.7.3.2 | program | high |
| 72 | third-party | udpxy | — | program | high |
| 73 | third-party | usb_modeswitch | 2.4.0 | program | high |
| 74 | third-party | libusb | — | shared-lib | high |
| 75 | third-party | libusb-compat | — | shared-lib | high |
| 76 | third-party | hub-ctrl | — | program | high |
| 77 | third-party | sd-idle | 1.00 | program | high |
| 78 | third-party | sdparm | 1.02 | program | high |
| 79 | third-party | schedutils | — | program | medium |
| 80 | third-party | hotplug2 | — | program | high |
| 81 | third-party | udev | — | program | high |
| 82 | third-party | comgt | 0.32 | program | high |
| 83 | third-party | ntfs-3g | 2010.10.2 | program | high |
| 84 | third-party | hfsprogs | — | program | medium |
| 85 | third-party | minidlna | 1.2.1 | program | high |
| 86 | third-party | mt-daapd | 0.2.4.2 | program | high |
| 87 | third-party | ministun | 0.4 | program | high |
| 88 | third-party | netstat-nat | 1.4.10 | program | high |
| 89 | third-party | lprng | — | program | medium |
| 90 | third-party | robocfg | — | program | high |
| 91 | third-party | phddns | — | program | high |
| 92 | third-party | email | 3.1.3 | program | medium |
| 93 | third-party | avahi | 0.7 | program | high |
| 94 | third-party | libdaemon | — | shared-lib | high |
| 95 | third-party | ffmpeg | 4.0.2 | shared-lib | high |
| 96 | third-party | flac | 1.2.1 | shared-lib | high |
| 97 | third-party | libogg | — | shared-lib | high |
| 98 | third-party | libvorbis | 1.2.3 | shared-lib | high |
| 99 | third-party | libid3tag | 0.15.1b | shared-lib | high |
| 100 | third-party | libexif | — | shared-lib | high |
| 101 | third-party | libjpeg | 6b | shared-lib | high |
| 102 | third-party | gdbm | 1.8.3 | shared-lib | high |
| 103 | third-party | libiconv | — | shared-lib | high |
| 104 | third-party | ookla-speedtest | 3.6.5.2 | program | high |
| 105 | third-party | openssl | 1.0.2a | static-embedded | high |
| 106 | third-party | openssl | 1.1.0e | static-embedded | high |
| 107 | third-party | zlib | 1.2.3 | static-embedded | high |
| 108 | third-party | zlib | 1.2.8 | static-embedded | high |
| 109 | third-party | curl | 7.57.0-DEV | static-embedded | high |
| 110 | third-party | mbedtls | 2.16.0 | static-embedded | high |
| 111 | third-party | polarssl | 1.2.3 | static-embedded | high |
| 112 | third-party | pjproject | — | static-embedded | high |
| 113 | third-party | speex | 1.2beta3 | static-embedded | high |
| 114 | third-party | uclibc | 0.9.28 | shared-lib | high |
| 115 | third-party | gcc | 3.4.2 | shared-lib | high |
| 116 | third-party | ipkg | 0.99.163 | program | high |
| 117 | third-party | curl | 7.24.0 | shared-lib | high |
| 118 | third-party | openssl | 1.0.2j | shared-lib | high |
| 119 | third-party | bzip2 | 1.0.6 | shared-lib | high |
| 120 | third-party | libpar2 | 0.2 | shared-lib | high |
| 121 | third-party | libsigc++ | 2.2.3 | shared-lib | high |
| 122 | third-party | ncurses | 5.7 | shared-lib | high |
| 123 | third-party | readline | 6.1 | shared-lib | high |
| 124 | third-party | spawn-fcgi | 1.6.3 | program | high |
| 125 | third-party | wxwidgets | 2.8.12 | shared-lib | high |
| 126 | third-party | lighttpd | 1.4.39 | program | high |
| 127 | third-party | transmission | 2.92 | program | high |
| 128 | third-party | nzbget | 0.7.0 | program | medium |
| 129 | third-party | amule | — | program | high |
| 130 | third-party | snarf | 7.0 | program | high |
| 131 | vendor | asus rc/httpd core (asuswrt 3.0.0.4.386) | — | program | high |
| 132 | vendor | asus aimesh (cfg_mnt) | — | program | high |
| 133 | vendor | asus aicloud / smartsync | — | program | high |
| 134 | vendor | asus download master | — | program | high |
| 135 | vendor | booster agent | — | program | medium |

## 1. linux 2.6.36.4 (third-party, kernel, confidence high)

- files: `RT-AC68U_3.0.0.4_386_40558-gc48f410.trx!/trx-partition0(lzma kernel)`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/cdrom/cdrom.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/connector/cn.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/mii.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/tun.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/usb/asix.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/usb/cdc_ether.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/usb/cdc_mbim.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/usb/cdc_ncm.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/usb/qmi_wwan.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/usb/rndis_host.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/usb/usbnet.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/scsi/scsi_mod.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/scsi/scsi_wait_scan.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/scsi/sd_mod.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/scsi/sg.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/scsi/sr_mod.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/cdc-acm.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/cdc-wdm.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/ehci-hcd.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/mon/usbmon.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/ohci-hcd.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/option.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/usb-storage.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/usb_wwan.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/usbcore.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/usblp.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/usbserial.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/usb/xhci-hcd.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/cuse.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/ext2.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/ext3.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/ext4/ext4.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/fat.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/hfs.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/hfsplus.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/jbd.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/jbd2/jbd2.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/jffs2.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/mbcache.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/nls_cp437.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/nls_cp850.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/nls_cp852.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/nls_cp866.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/nls_cp932.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/nls_cp936.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/nls_cp949.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/nls_cp950.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/nls_euc-jp.ko`, `lib/modules/2.6.36.4brcmarm/kernel/fs/vfat.ko`, `lib/modules/2.6.36.4brcmarm/kernel/lib/crc16.ko`, `lib/modules/2.6.36.4brcmarm/kernel/lib/libcrc32c.ko`, `lib/modules/2.6.36.4brcmarm/kernel/lib/zlib_deflate.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_arp.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_arpreply.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_dnat.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_ip.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_ip6.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_limit.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_log.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_mark.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_pkttype.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_redirect.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_skipctf.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_snat.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_stp.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebt_vlan.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebtable_broute.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebtable_filter.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebtable_nat.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/bridge/netfilter/ebtables.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/ipt_NETMAP.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/ipt_REDIRECT.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/ipt_ROUTE.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/ipt_TOS.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/ipt_ipp2p.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/ipt_time.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/ipt_tos.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/ipt_web.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/ipt_webmon.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/nf_nat_ftp.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/nf_nat_h323.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/nf_nat_rtsp.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/netfilter/nf_nat_sip.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv4/tunnel4.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv6/netfilter/ip6t_LOG.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv6/netfilter/ip6t_REJECT.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv6/netfilter/ip6t_ROUTE.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv6/netfilter/ip6table_filter.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv6/netfilter/ip6table_mangle.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/ipv6/sit.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/nf_conntrack_ftp.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/nf_conntrack_h323.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/nf_conntrack_rtsp.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/nf_conntrack_sip.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/xt_HL.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/xt_NFQUEUE.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/xt_condition.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/xt_dscp.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/xt_geoip.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/xt_hashlimit.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/xt_hl.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/xt_length.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/xt_quota.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/netfilter/xt_recent.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/sched/sch_hfsc.ko`, `lib/modules/2.6.36.4brcmarm/kernel/net/sched/sch_tbf.ko`
- version basis: "Linux version 2.6.36.4brcmarm (root@asus) (gcc version 4.5.3 (Buildroot 2012.02) ) #1 SMP PREEMPT Tue Oct 20 11:53:01 CST 2020" in LZMA-decompressed TRX partition 0; modules vermagic=2.6.36.4brcmarm
- notes: Kernel is TRX partition 0 (LZMA at offset 0x1c of the .trx). All in-tree modules under lib/modules/2.6.36.4brcmarm (incl. vendor-patched netfilter extras ipt_webmon, ipt_ipp2p, xt_geoip, ipt_ROUTE, ebt_skipctf, nf_*_rtsp) are counted here; Broadcom (et/ctf/emf/igs/dpsta/wl) and Tuxera (tntfs/tfat/thfsplus) modules are separate components.

## 2. broadcom-wl 6.37.14.126 (third-party, kernel-module, confidence high)

- files: `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/wl.ko`
- version basis: "Broadcom BCM%04x 802.11 Wireless Controller 6.37.14.126 (r561982)" in wl.ko
- notes: license=Proprietary

## 3. broadcom-hnd 6.37.14.126 (third-party, kernel-module, confidence high)

- files: `bin/eapd`, `bin/wps_monitor`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/ctf.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/dpsta/dpsta.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/emf.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/et.ko`, `lib/modules/2.6.36.4brcmarm/kernel/drivers/net/igs.ko`, `usr/lib/libbcm.so`, `usr/lib/libbcmcrypto.so`, `usr/lib/libupnp.so`, `usr/sbin/acsd`, `usr/sbin/emf`, `usr/sbin/epi_ttcp`, `usr/sbin/et`, `usr/sbin/igs`, `usr/sbin/nas`, `usr/sbin/wl`, `usr/sbin/wlconf`
- version basis: "6.37.14.126 (r561982)" in et.ko
- notes: Broadcom HND SDK: proprietary ctf/emf/igs/et/dpsta modules (license=Proprietary) and SDK userland (nas, eapd, wps_monitor, acsd, wl, wlconf, et/emf/igs CLIs, epi_ttcp, libbcm, libbcmcrypto, libupnp). libupnp.so carries its own "7.14.124.5204" string; userland binaries state no version.

## 4. broadcom-cfe 6.37.14.86 (third-party, firmware-blob, confidence high)

- files: `rom/cfe/cfe_1.0.2.0.bin`, `rom/cfe/cfe_1.0.2.0_esmt.bin`, `rom/cfe/cfe_tmo.bin`
- version basis: "6.37.14.86 (r...)" CFE version string inside the LZMA-compressed CFE body (decompressed at 0x1c004/0x24004); "CFE version %s based on BBP" format; bl_version= in embedded NVRAM defaults is the ASUS bootloader build number
- notes: ASUS-built Broadcom CFE bootloader images shipped in /rom/cfe for in-field bootloader upgrade (not the running boot code). Build dates 2014-2018.

## 5. broadcom-cfe 7.14.131.56 (third-party, firmware-blob, confidence high)

- files: `rom/cfe/cfe_ac66u_b1_1.1.2.0.bin`, `rom/cfe/cfe_rt-ac68u_5636_c0_1.3.0.7.bin`
- version basis: "7.14.131.56 (r...)" CFE version string inside the LZMA-compressed CFE body (decompressed at 0x1c004/0x24004); "CFE version %s based on BBP" format; bl_version= in embedded NVRAM defaults is the ASUS bootloader build number
- notes: ASUS-built Broadcom CFE bootloader images shipped in /rom/cfe for in-field bootloader upgrade (not the running boot code). Build dates 2014-2018.

## 6. broadcom-cfe 7.14.164.303 (third-party, firmware-blob, confidence high)

- files: `rom/cfe/cfe_rt-ac68u_v2_5003_1.0.2.9.bin`
- version basis: "7.14.164.303 (r...)" CFE version string inside the LZMA-compressed CFE body (decompressed at 0x1c004/0x24004); "CFE version %s based on BBP" format; bl_version= in embedded NVRAM defaults is the ASUS bootloader build number
- notes: ASUS-built Broadcom CFE bootloader images shipped in /rom/cfe for in-field bootloader upgrade (not the running boot code). Build dates 2014-2018.

## 7. tuxera-ntfs 3018.6.5.3 (third-party, kernel-module, confidence high)

- files: `lib/modules/2.6.36.4brcmarm/kernel/fs/tntfs.ko`
- version basis: "Tuxera NTFS driver 3018.6.5.3" in tntfs.ko; rom/Tuxera-VERSION-INFO NTFS=3018.6.5.3

## 8. tuxera-fat 3015.1.29.5_1 (third-party, kernel-module, confidence high)

- files: `lib/modules/2.6.36.4brcmarm/kernel/fs/tfat.ko`
- version basis: "Tuxera FAT 12/16/32 driver version 3015.1.29.5_1" in tfat.ko; Tuxera-VERSION-INFO TFAT=3015.1.29.5_1

## 9. tuxera-hfsplus 3017.6.20 (third-party, kernel-module, confidence high)

- files: `lib/modules/2.6.36.4brcmarm/kernel/fs/thfsplus.ko`
- version basis: "Tuxera HFS+ driver 3017.6.20" in thfsplus.ko; Tuxera-VERSION-INFO HFSPLUS=3017.6.20

## 10. tuxera-ntfsprogs 3017.7.18.13 (third-party, program, confidence high)

- files: `usr/sbin/mkntfs`, `usr/sbin/ntfsck`
- version basis: "3017.7.18.13" in mkntfs and ntfsck; Tuxera-VERSION-INFO NTFSPROGS=3017.7.18.13

## 11. tuxera-fatprogs 3014.9.11 (third-party, program, confidence high)

- files: `usr/sbin/fatfsck`, `usr/sbin/mkfatfs`
- version basis: "3014.9.11" in fatfsck and mkfatfs; Tuxera-VERSION-INFO TFATPROGS=3014.9.11

## 12. tuxera-hfsprogs 3014.7.28 (third-party, program, confidence high)

- files: `usr/sbin/fsck_hfs`, `usr/sbin/newfs_hfs`
- version basis: "3014.7.28" in fsck_hfs and newfs_hfs (statically linked); Tuxera-VERSION-INFO HFSPROGS=3014.7.28

## 13. trend-micro-dpi (third-party, kernel-module, confidence high)

- files: `usr/bwdpi/tdts.ko`, `usr/bwdpi/tdts_udb.ko`, `usr/bwdpi/tdts_udbfw.ko`, `usr/lib/libshn_pctrl.so`, `usr/lib/libshn_utils.so`, `usr/sbin/dcd`, `usr/sbin/shn_ctrl`, `usr/sbin/tcd`, `usr/sbin/tdts_rule_agent`, `usr/sbin/wred`, `usr/sbin/wred_set_conf`, `usr/sbin/wred_set_wbl`
- version basis: not stated in image
- notes: Trend Micro DPI/SHN engine (AiProtection/Adaptive QoS). Sub-versions stated: tdts_udb.ko "SHN Release Version: 2.0.1", "UDB Core Version: 0.2.18"; tdts_udbfw.ko build path SHN-1.0-ASUS_0.2.20; wred "middle ware for Trend Micro kernel engine". No single product version; version omitted.

## 14. busybox 1.25.1 (third-party, program, confidence high)

- files: `bin/busybox`
- version basis: "BusyBox v1.25.1 (2020-10-20 11:47:29 CST)" in bin/busybox

## 15. uclibc (third-party, shared-lib, confidence high)

- files: `lib/ld-uClibc.so.0`, `lib/libc.so.0`, `lib/libcrypt.so.0`, `lib/libdl.so.0`, `lib/libm.so.0`, `lib/libnsl.so.0`, `lib/libpthread.so.0`, `lib/librt.so.0`, `lib/libutil.so.0`, `usr/lib/libresolv.so.0`
- version basis: not stated in image
- notes: uClibc runtime (ld-uClibc.so.0, __uClibc_main); no version string or versioned file names in the rootfs.

## 16. gcc 4.5.3 (third-party, shared-lib, confidence high)

- files: `lib/libgcc_s.so.1`, `usr/lib/libstdc++.so.6`
- version basis: "GCC: (Buildroot 2012.02) 4.5.3" in lib/libgcc_s.so.1 and usr/lib/libstdc++.so.6 (+ gcc-4.5.3 build paths in libstdc++)
- notes: GCC runtime libraries (libgcc_s, libstdc++).

## 17. e2fsprogs 1.42.13 (third-party, shared-lib, confidence high)

- files: `usr/lib/libblkid.so.1.0`, `usr/lib/libcom_err.so.2.1`, `usr/lib/libe2p.so.2.3`, `usr/lib/libext2fs.so.2.4`, `usr/lib/libuuid.so.1.2`, `usr/sbin/e2fsck`, `usr/sbin/mke2fs`
- version basis: "EXT2FS Library version 1.42.13" in usr/lib/libext2fs.so.2.4
- notes: libblkid/libuuid here are the e2fsprogs-bundled versions (sonames .so.1.0/.so.1.2 with e2fsprogs deps).

## 18. openssl 1.1.1g (third-party, shared-lib, confidence high)

- files: `usr/lib/libcrypto.so.1.1`, `usr/lib/libssl.so.1.1`, `usr/sbin/openssl`
- version basis: "OpenSSL 1.1.1g  21 Apr 2020" in libssl.so.1.1, libcrypto.so.1.1, usr/sbin/openssl

## 19. zlib 1.2.5 (third-party, shared-lib, confidence high)

- files: `rom/zlib_1.2.5-1_arm.ipk!/opt/lib/libz.so.1.2.5`, `usr/lib/libz.so.1`
- version basis: "deflate 1.2.5 Copyright 1995-2010" / "inflate 1.2.5" in usr/lib/libz.so.1; ipk control Version 1.2.5-1 and same banners in rom/zlib_1.2.5-1_arm.ipk

## 20. curl 7.67.0 (third-party, shared-lib, confidence high)

- files: `usr/lib/libcurl.so.4.6.0`, `usr/sbin/curl`
- version basis: "libcurl/7.67.0" in libcurl.so.4.6.0; "curl 7.67.0 (arm-unknown-linux-gnu)" in usr/sbin/curl
- notes: rpaths in lighttpd modules name curl-7.21.7 (stale build path, not the shipped version).

## 21. dropbear 2019.78 (third-party, program, confidence high)

- files: `usr/bin/dropbearmulti`
- version basis: "SSH-2.0-dropbear_2019.78" in usr/bin/dropbearmulti

## 22. dnsmasq 2.81 (third-party, program, confidence high)

- files: `usr/sbin/dnsmasq`
- version basis: "Dnsmasq version %s" followed by "2.81" and "Copyright (c) 2000-2020 Simon Kelley" in usr/sbin/dnsmasq

## 23. iptables 1.4.12.2 (third-party, program, confidence high)

- files: `usr/lib/libip4tc.so`, `usr/lib/libip6tc.so`, `usr/lib/libiptc.so`, `usr/lib/libxtables.so`, `usr/lib/xtables/libip6t_HL.so`, `usr/lib/xtables/libip6t_LOG.so`, `usr/lib/xtables/libip6t_REJECT.so`, `usr/lib/xtables/libip6t_ROUTE.so`, `usr/lib/xtables/libip6t_ah.so`, `usr/lib/xtables/libip6t_dst.so`, `usr/lib/xtables/libip6t_eui64.so`, `usr/lib/xtables/libip6t_frag.so`, `usr/lib/xtables/libip6t_hbh.so`, `usr/lib/xtables/libip6t_hl.so`, `usr/lib/xtables/libip6t_icmp6.so`, `usr/lib/xtables/libip6t_ipv6header.so`, `usr/lib/xtables/libip6t_mh.so`, `usr/lib/xtables/libip6t_rt.so`, `usr/lib/xtables/libip6t_webstr.so`, `usr/lib/xtables/libipt_CLUSTERIP.so`, `usr/lib/xtables/libipt_DNAT.so`, `usr/lib/xtables/libipt_ECN.so`, `usr/lib/xtables/libipt_LOG.so`, `usr/lib/xtables/libipt_MASQUERADE.so`, `usr/lib/xtables/libipt_MIRROR.so`, `usr/lib/xtables/libipt_NETMAP.so`, `usr/lib/xtables/libipt_REDIRECT.so`, `usr/lib/xtables/libipt_REJECT.so`, `usr/lib/xtables/libipt_ROUTE.so`, `usr/lib/xtables/libipt_SAME.so`, `usr/lib/xtables/libipt_SNAT.so`, `usr/lib/xtables/libipt_TOS.so`, `usr/lib/xtables/libipt_TRIGGER.so`, `usr/lib/xtables/libipt_TTL.so`, `usr/lib/xtables/libipt_ULOG.so`, `usr/lib/xtables/libipt_addrtype.so`, `usr/lib/xtables/libipt_ah.so`, `usr/lib/xtables/libipt_ecn.so`, `usr/lib/xtables/libipt_geoip.so`, `usr/lib/xtables/libipt_icmp.so`, `usr/lib/xtables/libipt_ipp2p.so`, `usr/lib/xtables/libipt_layer7.so`, `usr/lib/xtables/libipt_realm.so`, `usr/lib/xtables/libipt_tos.so`, `usr/lib/xtables/libipt_ttl.so`, `usr/lib/xtables/libipt_unclean.so`, `usr/lib/xtables/libipt_web.so`, `usr/lib/xtables/libipt_webstr.so`, `usr/lib/xtables/libxt_AUDIT.so`, `usr/lib/xtables/libxt_CHECKSUM.so`, `usr/lib/xtables/libxt_CLASSIFY.so`, `usr/lib/xtables/libxt_CONNMARK.so`, `usr/lib/xtables/libxt_CONNSECMARK.so`, `usr/lib/xtables/libxt_CT.so`, `usr/lib/xtables/libxt_DSCP.so`, `usr/lib/xtables/libxt_IDLETIMER.so`, `usr/lib/xtables/libxt_IMQ.so`, `usr/lib/xtables/libxt_LED.so`, `usr/lib/xtables/libxt_MARK.so`, `usr/lib/xtables/libxt_NFLOG.so`, `usr/lib/xtables/libxt_NFQUEUE.so`, `usr/lib/xtables/libxt_NOTRACK.so`, `usr/lib/xtables/libxt_RATEEST.so`, `usr/lib/xtables/libxt_SECMARK.so`, `usr/lib/xtables/libxt_SET.so`, `usr/lib/xtables/libxt_TCPMSS.so`, `usr/lib/xtables/libxt_TCPOPTSTRIP.so`, `usr/lib/xtables/libxt_TEE.so`, `usr/lib/xtables/libxt_TOS.so`, `usr/lib/xtables/libxt_TPROXY.so`, `usr/lib/xtables/libxt_TRACE.so`, `usr/lib/xtables/libxt_cluster.so`, `usr/lib/xtables/libxt_comment.so`, `usr/lib/xtables/libxt_connbytes.so`, `usr/lib/xtables/libxt_connlimit.so`, `usr/lib/xtables/libxt_connmark.so`, `usr/lib/xtables/libxt_conntrack.so`, `usr/lib/xtables/libxt_cpu.so`, `usr/lib/xtables/libxt_dccp.so`, `usr/lib/xtables/libxt_devgroup.so`, `usr/lib/xtables/libxt_dscp.so`, `usr/lib/xtables/libxt_esp.so`, `usr/lib/xtables/libxt_ethport.so`, `usr/lib/xtables/libxt_hashlimit.so`, `usr/lib/xtables/libxt_helper.so`, `usr/lib/xtables/libxt_iprange.so`, `usr/lib/xtables/libxt_ipvs.so`, `usr/lib/xtables/libxt_length.so`, `usr/lib/xtables/libxt_limit.so`, `usr/lib/xtables/libxt_mac.so`, `usr/lib/xtables/libxt_mark.so`, `usr/lib/xtables/libxt_multiport.so`, `usr/lib/xtables/libxt_osf.so`, `usr/lib/xtables/libxt_owner.so`, `usr/lib/xtables/libxt_physdev.so`, `usr/lib/xtables/libxt_pkttype.so`, `usr/lib/xtables/libxt_policy.so`, `usr/lib/xtables/libxt_quota.so`, `usr/lib/xtables/libxt_rateest.so`, `usr/lib/xtables/libxt_recent.so`, `usr/lib/xtables/libxt_sctp.so`, `usr/lib/xtables/libxt_set.so`, `usr/lib/xtables/libxt_socket.so`, `usr/lib/xtables/libxt_standard.so`, `usr/lib/xtables/libxt_state.so`, `usr/lib/xtables/libxt_statistic.so`, `usr/lib/xtables/libxt_string.so`, `usr/lib/xtables/libxt_tcp.so`, `usr/lib/xtables/libxt_tcpmss.so`, `usr/lib/xtables/libxt_time.so`, `usr/lib/xtables/libxt_tos.so`, `usr/lib/xtables/libxt_u32.so`, `usr/lib/xtables/libxt_udp.so`, `usr/sbin/xtables-multi`
- version basis: "1.4.12.2" (IPTABLES_VERSION) in usr/sbin/xtables-multi
- notes: includes vendor-added extensions (libipt_webstr, libipt_TRIGGER, libipt_layer7, libipt_ipp2p, libxt_IMQ, ...).

## 24. ebtables 2.0.10-4 (third-party, program, confidence high)

- files: `usr/lib/ebtables/libebt_ip.so`, `usr/lib/ebtables/libebt_mark.so`, `usr/lib/ebtables/libebt_redirect.so`, `usr/lib/ebtables/libebt_skipctf.so`, `usr/lib/ebtables/libebt_standard.so`, `usr/lib/ebtables/libebtable_broute.so`, `usr/lib/ebtables/libebtable_filter.so`, `usr/lib/ebtables/libebtable_nat.so`, `usr/lib/libebtc.so`, `usr/sbin/ebtables`
- version basis: "ebtables v2.0.10-4 (December 2011)" in usr/lib/libebtc.so

## 25. iproute2 ss111010 (third-party, program, confidence high)

- files: `usr/sbin/ip`, `usr/sbin/tc`
- version basis: "ip utility, iproute2-ss%s" + "111010" in usr/sbin/ip (same in tc)

## 26. bridge-utils 1.0.6 (third-party, program, confidence high)

- files: `usr/sbin/brctl`
- version basis: "1.0.6" (BRCTL_VERSION) in usr/sbin/brctl

## 27. conntrack-tools 1.4.5 (third-party, program, confidence high)

- files: `usr/sbin/conntrack`
- version basis: "%s v%s (conntrack-tools)" + "1.4.5" in usr/sbin/conntrack

## 28. libnetfilter_conntrack (third-party, shared-lib, confidence high)

- files: `usr/lib/libnetfilter_conntrack.so.3`
- version basis: not stated in image

## 29. libnetfilter_cttimeout (third-party, shared-lib, confidence high)

- files: `usr/lib/libnetfilter_cttimeout.so.1`
- version basis: not stated in image

## 30. libnfnetlink (third-party, shared-lib, confidence high)

- files: `usr/lib/libnfnetlink.so.0`
- version basis: not stated in image
- notes: rpath in libnetfilter_conntrack names libnfnetlink-1.0.1 (build path only).

## 31. libmnl (third-party, shared-lib, confidence high)

- files: `usr/lib/libmnl.so.0`
- version basis: not stated in image
- notes: rpath in libnetfilter_cttimeout names libmnl-1.0.4 (build path only); symbol versions up to LIBMNL_1.2.

## 32. ppp 2.4.7 (third-party, program, confidence high)

- files: `usr/lib/pppd/pppol2tp.so`, `usr/sbin/chat`, `usr/sbin/pppd`
- version basis: "2.4.7" next to "pppd %s started by %s" in usr/sbin/pppd; plugins state pppd 2.4.7

## 33. rp-pppoe 3.11 (third-party, program, confidence high)

- files: `usr/lib/pppd/rp-pppoe.so`, `usr/sbin/pppoe-relay`
- version basis: "3.11" in usr/sbin/pppoe-relay and usr/lib/pppd/rp-pppoe.so

## 34. accel-pptp 0.8.5 (third-party, program, confidence high)

- files: `usr/lib/pppd/pptp.so`, `usr/sbin/bcrelay`, `usr/sbin/pptpctrl`, `usr/sbin/pptpd`
- version basis: "accel-pptpd v%s" + "0.8.5" in usr/sbin/pptpd; "0.8.5" in usr/lib/pppd/pptp.so
- notes: accel-pptp (pptpd fork + pppd pptp plugin).

## 35. rp-l2tp 0.5-rtn (third-party, program, confidence high)

- files: `usr/lib/l2tp/cmd.so`, `usr/lib/l2tp/sync-pppd.so`, `usr/sbin/l2tp-control`, `usr/sbin/l2tpd`
- version basis: "0.5-rtn" in usr/sbin/l2tpd
- notes: Roaring Penguin rp-l2tp, "-rtn" fork version string.

## 36. openvpn 2.4.7 (third-party, program, confidence high)

- files: `usr/lib/openvpn-plugin-auth-pam.so`, `usr/sbin/openvpn`
- version basis: "OpenVPN 2.4.7 arm-unknown-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4]" in usr/sbin/openvpn

## 37. openpam (third-party, shared-lib, confidence high)

- files: `usr/lib/libpam.so.2`, `usr/lib/pam_unix.so`
- version basis: not stated in image
- notes: OPENPAM_RESTRICT_* strings in libpam.so.2.

## 38. lzo 2.03 (third-party, shared-lib, confidence high)

- files: `usr/lib/liblzo2.so.2`
- version basis: "2.03" (LZO_VERSION_STRING) in usr/lib/liblzo2.so.2

## 39. lz4 1.8.3 (third-party, shared-lib, confidence high)

- files: `usr/lib/liblz4.so.1.8.3`
- version basis: file name usr/lib/liblz4.so.1.8.3 (lz4 uses release number as library version)

## 40. wpa_supplicant 0.6.10 (third-party, program, confidence high)

- files: `usr/sbin/wpa_cli`, `usr/sbin/wpa_supplicant`
- version basis: "wpa_supplicant v0.6.10" / "wpa_cli v0.6.10"

## 41. quagga 0.99.24 (third-party, program, confidence high)

- files: `usr/lib/libzebra.so.0.0.0`, `usr/sbin/ripd`, `usr/sbin/watchquagga`, `usr/sbin/zebra`
- version basis: "Hello, this is Quagga (version 0.99.24)." in usr/lib/libzebra.so.0.0.0

## 42. igmpproxy 0.1.2 (third-party, program, confidence high)

- files: `usr/sbin/igmpproxy`
- version basis: "igmpproxy 0.1.2" in usr/sbin/igmpproxy

## 43. miniupnpd 1.9 (third-party, program, confidence high)

- files: `usr/sbin/miniupnpd`
- version basis: "AsusWRT/3.0.0.4 UPnP/1.1 MiniUPnPd/1.9", "version 1.9 started"

## 44. lldpd 0.9.8 (third-party, program, confidence high)

- files: `usr/lib/liblldpctl.so.4.8.0`, `usr/sbin/lldpcli`, `usr/sbin/lldpd`
- version basis: "lldpd 0.9.8" in usr/sbin/lldpd and lldpcli

## 45. lltd 1.2 (third-party, program, confidence high)

- files: `usr/sbin/lld2c`, `usr/sbin/lld2d`
- version basis: "RELEASE 1.2" in usr/sbin/lld2d and lld2c
- notes: Microsoft LLTD (Link Layer Topology Discovery) responder reference code.

## 46. ez-ipupdate 3.0.11b5 (third-party, program, confidence high)

- files: `usr/sbin/ez-ipupdate`
- version basis: "ez-ipupdate Version %s" + "3.0.11b5"

## 47. ntpclient (third-party, program, confidence high)

- files: `usr/sbin/ntpclient`
- version basis: not stated in image

## 48. odhcp6c (third-party, program, confidence high)

- files: `usr/sbin/odhcp6c`
- version basis: not stated in image

## 49. 6relayd (third-party, program, confidence high)

- files: `usr/sbin/6relayd`
- version basis: not stated in image

## 50. uqmi (third-party, program, confidence high)

- files: `usr/sbin/uqmi`
- version basis: not stated in image

## 51. usbmode (third-party, program, confidence high)

- files: `usr/sbin/usbmode`
- version basis: not stated in image
- notes: OpenWrt usbmode (links libubox, libblobmsg_json, json-c, libusb-1.0).

## 52. libubox (third-party, shared-lib, confidence high)

- files: `usr/lib/libblobmsg_json.so`, `usr/lib/libubox.so`
- version basis: not stated in image

## 53. json-c 0.12.1 (third-party, shared-lib, confidence high)

- files: `usr/lib/libjson-c.so.2.0.2`
- version basis: "0.12.1" (json_c_version) in usr/lib/libjson-c.so.2.0.2

## 54. jansson (third-party, shared-lib, confidence high)

- files: `usr/lib/libjansson.so`
- version basis: not stated in image

## 55. sqlite 3.25.3 (third-party, shared-lib, confidence high)

- files: `usr/lib/libsqlite3.so.0.8.6`, `usr/sbin/sqlite3`
- version basis: "3.25.3" and source id "2018-11-05 20:37:38 89e099fb..." in libsqlite3.so.0.8.6; "3.25.3" in usr/sbin/sqlite3

## 56. pcre 8.31 (third-party, shared-lib, confidence high)

- files: `rom/pcre_8.31-1_arm.ipk!/opt/bin/pcregrep`, `rom/pcre_8.31-1_arm.ipk!/opt/bin/pcretest`, `rom/pcre_8.31-1_arm.ipk!/opt/lib/libpcre.so.1.0.1`, `rom/pcre_8.31-1_arm.ipk!/opt/lib/libpcrecpp.so.0.0.0`, `rom/pcre_8.31-1_arm.ipk!/opt/lib/libpcreposix.so.0.0.1`, `usr/lib/libpcre.so.1.0.1`, `usr/lib/libpcreposix.so.0.0.1`
- version basis: "8.31 2012-07-06" in usr/lib/libpcre.so.1.0.1; ipk control Version 8.31-1

## 57. libxml2 2.7.7 (third-party, shared-lib, confidence high)

- files: `usr/lib/libxml2.so.2`
- version basis: "20707" (xmlParserVersion) in usr/lib/libxml2.so.2; libneon banner "libxml 2.7.7"

## 58. libxml2 2.7.8 (third-party, shared-lib, confidence high)

- files: `rom/libxml2_2.7.8-1_arm.ipk!/opt/bin/xmlcatalog`, `rom/libxml2_2.7.8-1_arm.ipk!/opt/bin/xmllint`, `rom/libxml2_2.7.8-1_arm.ipk!/opt/lib/libxml2.so.2.7.8`
- version basis: ipk control "Version: 2.7.8-1"; "20708" in libxml2.so.2.7.8

## 59. expat 2.0.1 (third-party, shared-lib, confidence high)

- files: `rom/expat_2.0.1-1_arm.ipk!/opt/lib/libexpat.so.1.5.2`, `usr/lib/libexpat.so.1.5.2`
- version basis: "expat_2.0.1" in usr/lib/libexpat.so.1.5.2; ipk Version 2.0.1-1

## 60. libevent 2.0.21-stable (third-party, shared-lib, confidence high)

- files: `usr/lib/libevent-2.0.so.5`
- version basis: "2.0.21-stable" in usr/lib/libevent-2.0.so.5

## 61. libevent 2.0.20-stable (third-party, shared-lib, confidence high)

- files: `rom/libevent_2.0.20-1_arm.ipk!/opt/lib/libevent-2.0.so.5.1.8`, `rom/libevent_2.0.20-1_arm.ipk!/opt/lib/libevent_core-2.0.so.5.1.8`, `rom/libevent_2.0.20-1_arm.ipk!/opt/lib/libevent_extra-2.0.so.5.1.8`, `rom/libevent_2.0.20-1_arm.ipk!/opt/lib/libevent_openssl-2.0.so.5.1.8`, `rom/libevent_2.0.20-1_arm.ipk!/opt/lib/libevent_pthreads-2.0.so.5.1.8`
- version basis: "2.0.20-stable" in libevent-2.0.so.5.1.8; ipk Version 2.0.20-1

## 62. neon 0.30.2 (third-party, shared-lib, confidence high)

- files: `usr/lib/libneon.so.27.3.2`
- version basis: "neon 0.30.2: Library build, IPv6, libxml 2.7.7, zlib 1.2.5, OpenSSL 1.1.1g" in libneon.so.27.3.2

## 63. libgcrypt 1.5.1 (third-party, shared-lib, confidence high)

- files: `usr/lib/libgcrypt.so.11.8.0`
- version basis: "This is Libgcrypt 1.5.1 - The GNU Crypto Library"

## 64. libgpg-error (third-party, shared-lib, confidence high)

- files: `usr/lib/libgpg-error.so.0.8.0`
- version basis: not stated in image
- notes: only an rpath build path (libgpg-error-1.10) in other libraries mentions a version; not used.

## 65. netatalk 3.0.5 (third-party, program, confidence high)

- files: `usr/bin/ad`, `usr/bin/afppasswd`, `usr/bin/dbd`, `usr/bin/uniconv`, `usr/lib/libatalk.so.6.0.0`, `usr/lib/netatalk/uams_dhx2_passwd.so`, `usr/lib/netatalk/uams_dhx_passwd.so`, `usr/lib/netatalk/uams_guest.so`, `usr/lib/netatalk/uams_passwd.so`, `usr/lib/netatalk/uams_randnum.so`, `usr/sbin/afpd`, `usr/sbin/cnid_dbd`, `usr/sbin/cnid_metad`
- version basis: "3.0.5" in usr/sbin/afpd and libatalk.so.6.0.0 (and ad/dbd/uniconv/cnid_*)

## 66. berkeley-db 4.8.30 (third-party, shared-lib, confidence high)

- files: `usr/lib/libdb-4.8.so`
- version basis: "Berkeley DB 4.8.30: (April  9, 2010)" in usr/lib/libdb-4.8.so

## 67. samba 3.5.8 (third-party, shared-lib, confidence high)

- files: `usr/lib/libsmbclient.so.0`
- version basis: "3.5.8" (SAMBA_VERSION_STRING) in usr/lib/libsmbclient.so.0
- notes: libsmbclient is built from a different Samba tree than samba_multicall.

## 68. samba 3.6.25 (third-party, program, confidence high)

- files: `usr/sbin/samba_multicall`
- version basis: "3.6.25" next to "Version %s"/"smbd version %s started." in usr/sbin/samba_multicall

## 69. vsftpd 2.0.4 (third-party, program, confidence high)

- files: `usr/sbin/vsftpd`
- version basis: "vsftpd: version 2.0.4"

## 70. wget 1.20.1 (third-party, program, confidence high)

- files: `usr/sbin/wget`
- version basis: "GNU Wget %s" format + "1.20.1" in usr/sbin/wget

## 71. socat 1.7.3.2 (third-party, program, confidence high)

- files: `usr/sbin/socat`
- version basis: "socat version %s on %s" + "1.7.3.2"

## 72. udpxy (third-party, program, confidence high)

- files: `usr/sbin/udpxy`
- version basis: not stated in image
- notes: "udpxy v. %s (Build %d)" format only; version value not found.

## 73. usb_modeswitch 2.4.0 (third-party, program, confidence high)

- files: `usr/sbin/usb_modeswitch`
- version basis: "2.4.0" next to "usb_modeswitch: handle USB devices with multiple modes"

## 74. libusb (third-party, shared-lib, confidence high)

- files: `usr/lib/libusb-1.0.so.0`
- version basis: not stated in image
- notes: "libusb v%u.%u.%u.%u%s" format only.

## 75. libusb-compat (third-party, shared-lib, confidence high)

- files: `usr/lib/libusb-0.1.so.4`
- version basis: not stated in image
- notes: "libusb-compat %s: %s" strings; wraps libusb-1.0.

## 76. hub-ctrl (third-party, program, confidence high)

- files: `usr/sbin/hub-ctrl`
- version basis: not stated in image

## 77. sd-idle 1.00 (third-party, program, confidence high)

- files: `usr/sbin/sd-idle-2.6`
- version basis: "%s version %s" + "1.00" in usr/sbin/sd-idle-2.6

## 78. sdparm 1.02 (third-party, program, confidence high)

- files: `usr/bin/sdparm`
- version basis: "version: %s" + "1.02 20071008" in usr/bin/sdparm

## 79. schedutils (third-party, program, confidence medium)

- files: `usr/bin/taskset`
- version basis: not stated in image
- notes: "taskset version VERSION" (unexpanded macro); same 7568-byte binary as in NETGEAR R7000.

## 80. hotplug2 (third-party, program, confidence high)

- files: `sbin/hotplug2`
- version basis: not stated in image

## 81. udev (third-party, program, confidence high)

- files: `sbin/udevtrigger`
- version basis: not stated in image

## 82. comgt 0.32 (third-party, program, confidence high)

- files: `bin/comgt`
- version basis: "comgt version %s Copyright Paul Hardwick" + "0.32" in bin/comgt

## 83. ntfs-3g 2010.10.2 (third-party, program, confidence high)

- files: `bin/ntfs-3g`
- version basis: "2010.10.2" next to "ntfs-3g" / "integrated FUSE" in bin/ntfs-3g

## 84. hfsprogs (third-party, program, confidence medium)

- files: `usr/sbin/fsck.hfsplus`, `usr/sbin/mkfs.hfsplus`
- version basis: not stated in image
- notes: Linux port of Apple diskdev_cmds (fsck_hfs messages, Mac OS 8.1 wrapper text); dynamically linked, distinct from the static Tuxera fsck_hfs/newfs_hfs.

## 85. minidlna 1.2.1 (third-party, program, confidence high)

- files: `usr/sbin/minidlna`
- version basis: "Starting MiniDLNA version 1.2.1.", "MiniDLNA/1.2.1"

## 86. mt-daapd 0.2.4.2 (third-party, program, confidence high)

- files: `usr/sbin/mt-daapd`
- version basis: "mt-daapd 0.2.4.2"

## 87. ministun 0.4 (third-party, program, confidence high)

- files: `usr/sbin/ministun`
- version basis: "ministun v0.4"

## 88. netstat-nat 1.4.10 (third-party, program, confidence high)

- files: `usr/sbin/netstat-nat`
- version basis: "1.4.10" in usr/sbin/netstat-nat

## 89. lprng (third-party, program, confidence medium)

- files: `usr/sbin/lpd`
- version basis: not stated in image
- notes: "LPRng: cleanup..." in usr/sbin/lpd (ASUS-modified LPRng)

## 90. robocfg (third-party, program, confidence high)

- files: `usr/sbin/robocfg`
- version basis: not stated in image
- notes: "Broadcom BCM5325/535x/536x/5311x switch configuration utility", Copyright Dmitry Ivanov / Oleg Vdovikin.

## 91. phddns (third-party, program, confidence high)

- files: `usr/sbin/phddns`
- version basis: not stated in image
- notes: Oray Peanut Hull DDNS client ("Enter your Oray account", phddns60.oray.net).

## 92. email 3.1.3 (third-party, program, confidence medium)

- files: `usr/sbin/email`
- version basis: bare "3.1.3" string in usr/sbin/email (Dean Jones email client usage text)
- notes: version string is not adjacent to an explicit "version" label.

## 93. avahi 0.7 (third-party, program, confidence high)

- files: `usr/lib/libavahi-common.so.3.5.3`, `usr/lib/libavahi-core.so.7.0.2`, `usr/sbin/avahi-daemon`
- version basis: "%s 0.7 starting up." in usr/sbin/avahi-daemon

## 94. libdaemon (third-party, shared-lib, confidence high)

- files: `usr/lib/libdaemon.so.0.5.0`
- version basis: not stated in image
- notes: .so.0.5.0 is a libtool version, not the upstream release.

## 95. ffmpeg 4.0.2 (third-party, shared-lib, confidence high)

- files: `usr/lib/libavcodec.so.58`, `usr/lib/libavformat.so.58`, `usr/lib/libavutil.so.56`
- version basis: "FFmpeg version 4.0.2" in libavcodec/libavformat/libavutil

## 96. flac 1.2.1 (third-party, shared-lib, confidence high)

- files: `usr/lib/libFLAC.so.8`
- version basis: "reference libFLAC 1.2.1 20070917" in libFLAC.so.8

## 97. libogg (third-party, shared-lib, confidence high)

- files: `usr/lib/libogg.so.0`
- version basis: not stated in image

## 98. libvorbis 1.2.3 (third-party, shared-lib, confidence high)

- files: `usr/lib/libvorbis.so.0`
- version basis: "Xiph.Org libVorbis 1.2.3" in libvorbis.so.0

## 99. libid3tag 0.15.1b (third-party, shared-lib, confidence high)

- files: `usr/lib/libid3tag.so.0`
- version basis: "ID3 Tag Library 0.15.1 (beta)" in libid3tag.so.0

## 100. libexif (third-party, shared-lib, confidence high)

- files: `usr/lib/libexif.so.12`
- version basis: not stated in image

## 101. libjpeg 6b (third-party, shared-lib, confidence high)

- files: `usr/lib/libjpeg.so`
- version basis: "6b  27-Mar-1998" (JVERSION) in usr/lib/libjpeg.so

## 102. gdbm 1.8.3 (third-party, shared-lib, confidence high)

- files: `usr/lib/libgdbm.so.3.0.0`
- version basis: "GDBM version 1.8.3. 10/15/2002"

## 103. libiconv (third-party, shared-lib, confidence high)

- files: `usr/lib/libiconv.so.2.5.1`
- version basis: not stated in image
- notes: _libiconv_version is a binary symbol; no version string.

## 104. ookla-speedtest 3.6.5.2 (third-party, program, confidence high)

- files: `usr/sbin/ookla`
- version basis: build path "/home/jenkins/workspace/d_release-speedtest-nano-3.6.5.2/..." and "3.6.5.2" in usr/sbin/ookla
- notes: "Speedtest by Ookla"; statically embeds libcurl 7.57.0-DEV and mbed TLS 2.16.0 (separate components).

## 105. openssl 1.0.2a (third-party, static-embedded, confidence high)

- files: `usr/lib/libshn_pctrl.so`, `usr/lib/libshn_utils.so`, `usr/sbin/dcd`
- version basis: "... part of OpenSSL 1.0.2a 19 Mar 2015" (RSA/AES/ASN.1/MD5/SHA1 ...) in libshn_pctrl.so, libshn_utils.so, dcd
- notes: Trend Micro binaries; build path SHN-1.0-ASUS_0.2.20/import/openssl/install.

## 106. openssl 1.1.0e (third-party, static-embedded, confidence high)

- files: `usr/sbin/wred`
- version basis: "OpenSSL 1.1.0e  16 Feb 2017" in usr/sbin/wred (statically linked, ENGINESDIR /usr/local/lib/engines-1.1)

## 107. zlib 1.2.3 (third-party, static-embedded, confidence high)

- files: `usr/sbin/dcd`, `usr/sbin/wred`
- version basis: "deflate 1.2.3 Copyright 1995-2005 Jean-loup Gailly" / "inflate 1.2.3" in usr/sbin/dcd and usr/sbin/wred

## 108. zlib 1.2.8 (third-party, static-embedded, confidence high)

- files: `usr/bwdpi/tdts.ko`
- version basis: "inflate 1.2.8 Copyright 1995-2013 Mark Adler" in usr/bwdpi/tdts.ko

## 109. curl 7.57.0-DEV (third-party, static-embedded, confidence high)

- files: `usr/sbin/ookla`
- version basis: "libcurl/7.57.0-DEV" in usr/sbin/ookla

## 110. mbedtls 2.16.0 (third-party, static-embedded, confidence high)

- files: `usr/sbin/ookla`
- version basis: "mbed TLS 2.16.0" in usr/sbin/ookla

## 111. polarssl 1.2.3 (third-party, static-embedded, confidence high)

- files: `bin/booster`
- version basis: "PolarSSL 1.2.3" and "PolarSSL/%d.%d.%d" in bin/booster

## 112. pjproject (third-party, static-embedded, confidence high)

- files: `usr/lib/libasusnatnl.so`
- version basis: not stated in image
- notes: pjlib/pjlib-util/pjnath/pjsip source paths ("../src/pjnath/ice_session.c", pjsip_tsx_lock_tls_id) and " PJ_VERSION : %s" in libasusnatnl.so. A bare "1.12.0" string is present but not tied to PJ_VERSION, so version omitted.

## 113. speex 1.2beta3 (third-party, static-embedded, confidence high)

- files: `usr/lib/libasusnatnl.so`
- version basis: "speex-1.2beta3" (SPEEX_VERSION) in usr/lib/libasusnatnl.so

## 114. uclibc 0.9.28 (third-party, shared-lib, confidence high)

- files: `rom/asus_base_apps_arm.tgz!/lib/ld-uClibc-0.9.28.so`, `rom/asus_base_apps_arm.tgz!/lib/libcrypt-0.9.28.so`, `rom/asus_base_apps_arm.tgz!/lib/libm-0.9.28.so`, `rom/asus_base_apps_arm.tgz!/lib/libpthread-0.9.28.so`, `rom/asus_base_apps_arm.tgz!/lib/libresolv-0.9.28.so`, `rom/asus_base_apps_arm.tgz!/lib/librt-0.9.28.so`, `rom/asus_base_apps_arm.tgz!/lib/libthread_db-0.9.28.so`, `rom/asus_base_apps_arm.tgz!/lib/libuClibc-0.9.28.so`, `rom/asus_base_apps_arm.tgz!/lib/libutil-0.9.28.so`, `rom/asus_base_apps_arm.tgz!/sbin/ldconfig`
- version basis: file names libuClibc-0.9.28.so, ld-uClibc-0.9.28.so ... in rom/asus_base_apps_arm.tgz; ipkg status "Package: uclibc-opt Version: 0.9.28-1"
- notes: sbin/ldconfig in the tarball is an x86 host build of uClibc ldconfig ("%s: uClibc version").

## 115. gcc 3.4.2 (third-party, shared-lib, confidence high)

- files: `rom/asus_base_apps_arm.tgz!/lib/libgcc_s.so.1`, `rom/asus_base_apps_arm.tgz!/lib/libstdc++.so.6.0.2`
- version basis: "GCC: (GNU) 3.4.2" in tgz lib/libgcc_s.so.1; ipkg status "Package: libstdc++ Version: 6.0.2-6"

## 116. ipkg 0.99.163 (third-party, program, confidence high)

- files: `rom/asus_base_apps_arm.tgz!/bin/ipkg`, `rom/asus_base_apps_arm.tgz!/lib/libipkg.so.0.0.0`
- version basis: ipkg status "Package: ipkg-opt Version: 0.99.163-10" in rom/asus_base_apps_arm.tgz

## 117. curl 7.24.0 (third-party, shared-lib, confidence high)

- files: `rom/asuslibcurl_7.24.0-1_arm.ipk!/opt/tmp/bin/curl`, `rom/asuslibcurl_7.24.0-1_arm.ipk!/opt/tmp/lib/libcurl.so.4.2.0`
- version basis: "libcurl/7.24.0" and "curl 7.24.0 (arm-unknown-linux-gnu)"; ipk "Package: asuslibcurl Version: 7.24.0-1"

## 118. openssl 1.0.2j (third-party, shared-lib, confidence high)

- files: `rom/asusopenssl_1.0.2j.v001_arm.ipk!/opt/tmp/bin/openssl`, `rom/asusopenssl_1.0.2j.v001_arm.ipk!/opt/tmp/lib/libcrypto.so.1.0.0`, `rom/asusopenssl_1.0.2j.v001_arm.ipk!/opt/tmp/lib/libssl.so.1.0.0`
- version basis: "OpenSSL 1.0.2j  26 Sep 2016" in libssl.so.1.0.0 / openssl; ipk "Package: asusopenssl Version: 1.0.2j.v001"

## 119. bzip2 1.0.6 (third-party, shared-lib, confidence high)

- files: `rom/bzip2_1.0.6-1_arm.ipk!/opt/bin/bzip2-bzip2`, `rom/bzip2_1.0.6-1_arm.ipk!/opt/bin/bzip2recover`, `rom/bzip2_1.0.6-1_arm.ipk!/opt/lib/libbz2.so.1.0.6`
- version basis: "1.0.6, 6-Sept-2010" in libbz2.so.1.0.6; ipk Version 1.0.6-1

## 120. libpar2 0.2 (third-party, shared-lib, confidence high)

- files: `rom/libpar2_0.2-5_arm.ipk!/opt/lib/libpar2.so.0.0.1`
- version basis: ipk control "Package: libpar2 Version: 0.2-5" (Source libpar2-0.2.tar.gz)

## 121. libsigc++ 2.2.3 (third-party, shared-lib, confidence high)

- files: `rom/libsigc++_2.2.3-1_arm.ipk!/opt/lib/libsigc-2.0.so.0.0.0`
- version basis: ipk control "Package: libsigc++ Version: 2.2.3-1"

## 122. ncurses 5.7 (third-party, shared-lib, confidence high)

- files: `rom/ncurses_5.7-3_arm.ipk!/opt/bin/infocmp`, `rom/ncurses_5.7-3_arm.ipk!/opt/bin/ncurses-clear`, `rom/ncurses_5.7-3_arm.ipk!/opt/bin/tic`, `rom/ncurses_5.7-3_arm.ipk!/opt/bin/toe`, `rom/ncurses_5.7-3_arm.ipk!/opt/bin/tput`, `rom/ncurses_5.7-3_arm.ipk!/opt/bin/tset`, `rom/ncurses_5.7-3_arm.ipk!/opt/lib/libform.so.5.7`, `rom/ncurses_5.7-3_arm.ipk!/opt/lib/libmenu.so.5.7`, `rom/ncurses_5.7-3_arm.ipk!/opt/lib/libncurses.so.5.7`, `rom/ncurses_5.7-3_arm.ipk!/opt/lib/libpanel.so.5.7`
- version basis: "ncurses 5.7.20081102" in libncurses.so.5.7; ipk Version 5.7-3

## 123. readline 6.1 (third-party, shared-lib, confidence high)

- files: `rom/readline_6.1-2_arm.ipk!/opt/lib/libhistory.so.6.1`, `rom/readline_6.1-2_arm.ipk!/opt/lib/libreadline.so.6.1`
- version basis: ipk control "Package: readline Version: 6.1-2"; file names libreadline.so.6.1, libhistory.so.6.1

## 124. spawn-fcgi 1.6.3 (third-party, program, confidence high)

- files: `rom/spawn-fcgi_1.6.3-1_arm.ipk!/opt/bin/spawn-fcgi`
- version basis: ipk control "Package: spawn-fcgi Version: 1.6.3-1"

## 125. wxwidgets 2.8.12 (third-party, shared-lib, confidence high)

- files: `rom/wxbase_2.8.12-1_arm.ipk!/opt/lib/libwx_baseu-2.8.so.0.8.0`, `rom/wxbase_2.8.12-1_arm.ipk!/opt/lib/libwx_baseu_net-2.8.so.0.8.0`, `rom/wxbase_2.8.12-1_arm.ipk!/opt/lib/libwx_baseu_xml-2.8.so.0.8.0`
- version basis: ipk control "Package: wxbase Version: 2.8.12-1" (Source wxWidgets-2.8.12)

## 126. lighttpd 1.4.39 (third-party, program, confidence high)

- files: `rom/asuslighttpd_3.1.0.97_arm.ipk!/opt/tmp/bin/asus_lighttpd`, `rom/asuslighttpd_3.1.0.97_arm.ipk!/opt/tmp/lib/mod_access.so`, `rom/asuslighttpd_3.1.0.97_arm.ipk!/opt/tmp/lib/mod_alias.so`, `rom/asuslighttpd_3.1.0.97_arm.ipk!/opt/tmp/lib/mod_auth.so`, `rom/asuslighttpd_3.1.0.97_arm.ipk!/opt/tmp/lib/mod_cgi.so`, `rom/asuslighttpd_3.1.0.97_arm.ipk!/opt/tmp/lib/mod_compress.so`, `rom/asuslighttpd_3.1.0.97_arm.ipk!/opt/tmp/lib/mod_dirlisting.so`, `rom/asuslighttpd_3.1.0.97_arm.ipk!/opt/tmp/lib/mod_indexfile.so`, `rom/asuslighttpd_3.1.0.97_arm.ipk!/opt/tmp/lib/mod_rewrite.so`, `rom/asuslighttpd_3.1.0.97_arm.ipk!/opt/tmp/lib/mod_staticfile.so`, `usr/lib/mod_access.so`, `usr/lib/mod_alias.so`, `usr/lib/mod_auth.so`, `usr/lib/mod_compress.so`, `usr/lib/mod_dirlisting.so`, `usr/lib/mod_indexfile.so`, `usr/lib/mod_redirect.so`, `usr/lib/mod_rewrite.so`, `usr/lib/mod_staticfile.so`, `usr/lib/mod_userdir.so`, `usr/lib/mod_usertrack.so`, `usr/lib/mod_webdav.so`, `usr/sbin/lighttpd`
- version basis: "lighttpd/1.4.39 (ssl) (Oct 20 2020 12:27:33)" in usr/sbin/lighttpd; "lighttpd/1.4.39 (ssl) (Feb 22 2017 ...)" in asuslighttpd ipk asus_lighttpd
- notes: ASUS-specific modules (mod_aicloud_*, mod_smbdav, mod_auth_ticket, ...) are in the ASUS AiCloud vendor component. asuslighttpd ipk Version 3.1.0.97 is ASUS packaging.

## 127. transmission 2.92 (third-party, program, confidence high)

- files: `rom/downloadmaster_3.1.0.101_arm.ipk!/opt/tmp/bin/dm2_transmission-daemon`
- version basis: "Transmission 2.92 (14714)" in dm2_transmission-daemon (rom/downloadmaster_3.1.0.101_arm.ipk)

## 128. nzbget 0.7.0 (third-party, program, confidence medium)

- files: `rom/downloadmaster_3.1.0.101_arm.ipk!/opt/tmp/bin/dm2_nzbget`
- version basis: bare "0.7.0" string alongside "nzbget version: %s" in dm2_nzbget
- notes: version string not directly adjacent to the format string.

## 129. amule (third-party, program, confidence high)

- files: `rom/downloadmaster_3.1.0.101_arm.ipk!/opt/tmp/bin/dm2_amulecmd`, `rom/downloadmaster_3.1.0.101_arm.ipk!/opt/tmp/bin/dm2_amuled`
- version basis: not stated in image
- notes: "aMule Version: %s", amulecmd; version value not found (wide strings checked).

## 130. snarf 7.0 (third-party, program, confidence high)

- files: `rom/downloadmaster_3.1.0.101_arm.ipk!/opt/tmp/bin/dm2_snarf`
- version basis: "snarf/7.0 (http://www.xach.com/snarf)" in dm2_snarf

## 131. asus rc/httpd core (asuswrt 3.0.0.4.386) (vendor, program, confidence high)

- files: `bin/rstats`, `lib/libasuslog.so`, `lib/libdisk.so`, `lib/libws.so`, `rom/cfe/mtd-write`, `sbin/rc`, `sbin/test_disk1`, `sbin/test_disk2`, `sbin/test_share`, `sbin/write_smb_conf`, `sbin/write_webdav_conf`, `usr/bin/asd`, `usr/lib/libasc.so`, `usr/lib/libasusnatnl.so`, `usr/lib/libbwdpi.so`, `usr/lib/libbwdpi_sql.so`, `usr/lib/libconn_diag.so`, `usr/lib/libletsencrypt.so`, `usr/lib/libmssl.so`, `usr/lib/libnt.so`, `usr/lib/libnvram.so`, `usr/lib/libpasswd.so`, `usr/lib/libptcsrv.so`, `usr/lib/libshared.so`, `usr/lib/libvpn.so`, `usr/lib/libwlc_nt_client.so`, `usr/lib/libws.so`, `usr/sbin/Notify_Event2NC`, `usr/sbin/Send_Event2ptcsrv`, `usr/sbin/aaews`, `usr/sbin/ahs`, `usr/sbin/arpstorm`, `usr/sbin/asusdiscovery`, `usr/sbin/asuslog`, `usr/sbin/bwdpi_sqlite`, `usr/sbin/colog`, `usr/sbin/dblog`, `usr/sbin/dblogcmd`, `usr/sbin/httpd`, `usr/sbin/hwinfo`, `usr/sbin/infosvr`, `usr/sbin/mastiff`, `usr/sbin/networkmap`, `usr/sbin/nt_actMail`, `usr/sbin/nt_center`, `usr/sbin/nt_db`, `usr/sbin/nt_monitor`, `usr/sbin/nvram`, `usr/sbin/protect_srv`, `usr/sbin/req_ptcsrv`, `usr/sbin/scsi-start`, `usr/sbin/snooper`, `usr/sbin/sysstate`, `usr/sbin/u2ec`, `usr/sbin/wlc_nt`, `usr/sbin/wlceventd`
- version basis: not stated in image
- notes: ASUSWRT router/ tree: rc, httpd, nvram/shared libs, notification center (nt_*), protection server, AiProtection glue (libbwdpi), asd/ahs security daemons, networkmap, infosvr, u2ec, wlceventd, libasusnatnl (ASUS NAT tunnel, statically embeds pjproject + speex). libshared.so states "3.0.0.4".

## 132. asus aimesh (cfg_mnt) (vendor, program, confidence high)

- files: `usr/lib/libamas-utils.so`, `usr/lib/libcfgmnt.so`, `usr/sbin/amas-utils-cli`, `usr/sbin/cfg_client`, `usr/sbin/cfg_reportstatus`, `usr/sbin/cfg_server`
- version basis: not stated in image

## 133. asus aicloud / smartsync (vendor, program, confidence high)

- files: `rom/asuslighttpd_3.1.0.97_arm.ipk!/opt/tmp/lib/mod_auth_ticket.so`, `usr/lib/liblightsql.so`, `usr/lib/libsmartsync_api.so`, `usr/lib/mod_aicloud_auth.so`, `usr/lib/mod_aicloud_invite.so`, `usr/lib/mod_aicloud_sharelink.so`, `usr/lib/mod_aidisk_access.so`, `usr/lib/mod_captive_portal_uam.so`, `usr/lib/mod_create_captcha_image.so`, `usr/lib/mod_query_field_json.so`, `usr/lib/mod_smbdav.so`, `usr/lighttpd/css/CloudUtil.jar`, `usr/sbin/asuswebstorage`, `usr/sbin/dropbox_client`, `usr/sbin/ftpclient`, `usr/sbin/google_client`, `usr/sbin/inotify`, `usr/sbin/lighttpd-arpping`, `usr/sbin/lighttpd-monitor`, `usr/sbin/sambaclient`, `usr/sbin/usbclient`, `usr/sbin/webdav_client`
- version basis: not stated in image
- notes: AiCloud lighttpd modules, smart-sync clients ("asuswebstorage-client/1.0.0.14.0", "asus-google-drive/0.1"), CloudUtil.jar (com/asus/aicloud classes, signed AICLOUDK).

## 134. asus download master (vendor, program, confidence high)

- files: `rom/downloadmaster_3.1.0.101_arm.ipk!/opt/etc/downloadmaster/downloadmaster/dm_apply.cgi`, `rom/downloadmaster_3.1.0.101_arm.ipk!/opt/etc/downloadmaster/downloadmaster/dm_disk_info.cgi`, `rom/downloadmaster_3.1.0.101_arm.ipk!/opt/etc/downloadmaster/downloadmaster/dm_print_status.cgi`, `rom/downloadmaster_3.1.0.101_arm.ipk!/opt/etc/downloadmaster/downloadmaster/dm_uploadbt.cgi`, `rom/downloadmaster_3.1.0.101_arm.ipk!/opt/tmp/bin/dm2_detect`, `rom/downloadmaster_3.1.0.101_arm.ipk!/opt/tmp/bin/dm2_snarfmaster`
- version basis: not stated in image
- notes: rom/downloadmaster_3.1.0.101_arm.ipk (ipk Version 3.1.0.101); bundles third-party transmission, nzbget, amule, snarf (separate components).

## 135. booster agent (vendor, program, confidence medium)

- files: `bin/booster`, `bin/booster_watchdog`
- version basis: not stated in image
- notes: Proprietary speed-test/telemetry agent (/tmp/.booster/agent-update.tar, EPLUS_PROTO__MODULE__SPEEDTEST); supplier not identified in the image, classed as vendor-shipped proprietary. Statically embeds PolarSSL 1.2.3 (separate component).

