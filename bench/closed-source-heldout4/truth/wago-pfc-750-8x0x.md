# Ground truth: wago-pfc-750-8x0x

- Product: WAGO PFC100/PFC200 G1 controller (750-8100/8101/8102, 750-8202..8208; TI AM335x/AM3505, ARMv7), firmware 03.10.08(22) FW22, update package WAGO_FW0750-8x0x_V031008_IX22_r68457.wup
- Layout: WAGO_FW0750-8x0x_V031008_IX22_r68457.wup is a zip of package-info.xml + PFC-Linux_update_V031008_22_r68457.raucb (46,664,088 B). The .raucb is a RAUC bundle: squashfs 4.0 gzip at offset 0 (signature appended) holding manifest.raucm, hooks, barebox.bin.pfc100/pfc200/pfc200v2/pfc200v3, mlo.pfc100/pfc200/pfc200v2/pfc200v3, barebox-compatible-versions and root.tar.gz (44,938,083 B). root.tar.gz is the PTXdist root file system (2878 files, 783 links) with the opkg database in usr/share/opkg/info (302 packages), the kernel as legacy uImage boot/linux ('Linux-5.15.19-rt29w04.00.01') and the board device trees in boot/. Paths are relative to the root.tar.gz root, except barebox.bin.* and mlo.* which are relative to the RAUC bundle squashfs root.
- Download: https://github.com/WAGO/pfc-firmware/releases/download/v03.10.08-22/WAGO_FW0750-8x0x_V031008_IX22_r68457.wup
- Built from the PTXdist opkg database (usr/share/opkg/info/*.control, *.list; every listed file checked present) cross-checked against binary banners; WAGO's own packages form the vendor entry.
- Left out: gsl 3.0.1 (Microsoft GSL, header-only; the package installs only a licence file and no gsl marker was found in any ELF); dtc v1.4.0 (only compiled .dtb board files are installed, not the dtc tool; the .dtb files count under the vendor entry).
- Kernel and barebox are compressed (LZO/xz payloads) and were not unpacked further; their versions come from the uImage name, module directory, opkg and the MLO xz payload.

Summary: 146 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### wago-pfc-firmware @ 03.10.08  (vendor, program, confidence high)
- Files: `usr/bin/netconfd`, `usr/bin/dataagent`, `usr/bin/opcua-server`, `var/www/wbm/pfc.js`, `etc/config-tools/config_tool_defines`, `usr/lib/libpackbus.so.1.0.1`, `usr/sbin/dalshell`, `usr/lib/libTscLED.so.0.0.3`, `usr/lib/libIoDrvKbus.so.0.0.1`, `usr/lib/libwstd.so.1.2.4`, `usr/sbin/retain_data`, `etc/REVISIONS`, `etc/SVNREVISION`, `usr/lib/libcanopen.so.0.3`, `usr/lib/libcanopens.so`, `usr/lib/libcanopenm.so`, `usr/lib/libcanlayer2.so`, `usr/lib/wide/libwidecanopens.so`, `usr/lib/libwidecanopen.so`, `usr/lib/wide/libwidecanopenm.so`, `usr/lib/wide/libwidecanlayer2.so`, `usr/sbin/cbm`, `usr/lib/libCmpCanConfig.so.0.0.1`, `usr/lib/libCmpKbusAsyncCom.so.0.0.1`, `usr/lib/libCmpModbusDiag.so.0.0.2`, `usr/lib/libIoDrvCanL2.so.0.0.1`, `usr/lib/libIoDrvCanM.so.0.0.1`, `usr/lib/libIoDrvCanS.so.0.0.2`, `usr/lib/libIoDrvDal.so.0.0.1`, `usr/lib/libIoDrvDps.so.0.0.1`, `usr/lib/libIoDrvModbusM.so.0.1.1`, `usr/lib/libIoDrvModbusS.so.0.3.3`, `usr/lib/libIoDrvSerial.so.0.0.1`, `usr/lib/libTscAsyncMgr.so.0.0.1`, `usr/lib/libTscChCfgOnline.so.0.0.1`, `usr/bin/chplcconfig`, `usr/lib/libTscComExtra.so.0.0.1`, `usr/lib/libTscComSwitch.so.0.0.4`, `usr/lib/libTscCurl.so.0.0.4`, `usr/lib/libTscDpsLib.so.0.0.1`
- Version basis: etc/REVISIONS 'FIRMWARE=03.10.08(22)'; etc/SVNREVISION 'svn68457@wago-pfcXXX' (branch wago-pfc200/V03.10.xx); package-info.xml FirmwareDescription Revision="3.10.8" ReleaseIndex="22"; file name WAGO_FW0750-8x0x_V031008_IX22_r68457.wup; 154 WAGO opkg packages (blspec-pfc, canopen, canopenwide, cbm, cds3-cmpcanconfig, cds3-cmpkbusasynccom, cds3-cmpmodbusdiag, cds3-iodrvcanl2, cds3-iodrvcanm, cds3-iodrvcans ...): CODESYS 3 'Tsc' components (cds3-*), KBus/DAL drivers, config-tools, Web-Based Management wbm-ng 2.16.7 + plugins, netconfd, OPC UA server, Cloud Connectivity dataagent (written by M&M Software for WAGO), board device trees (boot/*.dtb, package dtc)

### abseil-cpp @ 20211102.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libabsl_raw_hash_set.so.2111.0.0`, `usr/lib/libabsl_random_seed_sequences.so.2111.0.0`, `usr/lib/libabsl_time.so.2111.0.0`, `usr/lib/libabsl_spinlock_wait.so.2111.0.0`, `usr/lib/libabsl_cordz_functions.so.2111.0.0`, `usr/lib/libabsl_random_internal_pool_urbg.so.2111.0.0`, `usr/lib/libabsl_strings.so.2111.0.0`, `usr/lib/libabsl_str_format_internal.so.2111.0.0`, `usr/lib/libabsl_random_internal_randen_slow.so.2111.0.0`, `usr/lib/libabsl_random_internal_randen_hwaes.so.2111.0.0`, `usr/lib/libabsl_debugging_internal.so.2111.0.0`, `usr/lib/libabsl_low_level_hash.so.2111.0.0`
- Version basis: usr/share/opkg/info/abseil-cpp.control 'Version: 20211102.0'; build path 'build-target/abseil-cpp-20211102.0' in usr/lib/libabsl_*.so.2111.0.0

### aide @ 0.17.4  (third-party, executable, confidence high)
- Files: `usr/bin/aide`, `etc/init.d/aide_check`, `etc/config-tools/backup-restore/backup_aide_check`, `etc/aide.conf`
- Version basis: usr/share/opkg/info/aide.control 'Version: 0.17.4'

### azure-iot-sdk-c @ 1.6.0  (third-party, static, confidence high)
- Files: `usr/bin/dataagent`, `usr/share/licenses/oss/license.azure_1.6.0.txt`
- Version basis: usr/share/opkg/info/azure.control 'Version: 1.6.0'; statically linked into usr/bin/dataagent: build paths 'build-target/azure-iot-sdk-c-1.6.0/{c-utility,iothub_client,umqtt}/...'; the opkg package only installs the licence file

### barebox @ 2021.10.0  (third-party, bootloader, confidence high)
- Files: `barebox.bin.pfc100`, `barebox.bin.pfc200`, `barebox.bin.pfc200v2`, `barebox.bin.pfc200v3`, `mlo.pfc100`, `mlo.pfc200`, `mlo.pfc200v2`, `mlo.pfc200v3`, `etc/barebox-compatible-versions`
- Version basis: usr/share/opkg/info/barebox.control 'Version: 2021.10.0'; XZ payload at 0x5700 of mlo.pfc200v3 (RAUC bundle root) decompresses to 'barebox 2021.10.0w04.00.00_14 #1 Tue Jul 5 11:42'; barebox.bin.* and mlo.* are paths in the RAUC bundle root, not in the root file system

### bash @ 4.4.18  (third-party, executable, confidence high)
- Files: `usr/bin/bash`
- Version basis: usr/share/opkg/info/bash.control 'Version: 4.4.18'

### boost @ 1.68.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libboost_date_time.so.1.68.0`, `usr/lib/libboost_log.so.1.68.0`, `usr/lib/libboost_thread.so.1.68.0`, `usr/lib/libboost_regex.so.1.68.0`, `usr/lib/libboost_serialization.so.1.68.0`, `usr/lib/libboost_filesystem.so.1.68.0`, `usr/lib/libboost_system.so.1.68.0`, `usr/lib/libboost_log_setup.so.1.68.0`, `usr/lib/libboost_atomic.so.1.68.0`, `usr/lib/libboost_program_options.so.1.68.0`, `usr/lib/libboost_chrono.so.1.68.0`, `usr/lib/libboost_wserialization.so.1.68.0`
- Version basis: usr/share/opkg/info/boost.control 'Version: 1.68.0'

### bootpc @ 0.64  (third-party, executable, confidence high)
- Files: `usr/sbin/bootpc`, `usr/sbin/bootpc-startup`
- Version basis: usr/share/opkg/info/bootpc.control 'Version: 0.64'

### busybox @ 1.34.1  (third-party, executable, confidence high)
- Files: `usr/bin/busybox`, `etc/busybox.conf`, `etc/sysctl.conf`, `etc/init.d/inetd`, `etc/init.d/crond`, `etc/init.d/sysctl`, `etc/udhcpc.script`
- Version basis: usr/share/opkg/info/busybox.control 'Version: 1.34.1'; 'BusyBox v1.34.1' in usr/bin/busybox

### bzip2 @ 1.0.6  (third-party, executable, confidence high)
- Files: `usr/lib/libbz2.so.1.0.4`
- Version basis: usr/share/opkg/info/bzip2.control 'Version: 1.0.6'; '1.0.6, 6-Sept-2010' in usr/lib/libbz2.so.1.0.4

### c-ares @ 1.18.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libcares.so.2.5.1`
- Version basis: usr/share/opkg/info/c-ares.control 'Version: 1.18.1'

### ca-certificates @ 3.78  (third-party, data, confidence medium)
- Files: `etc/ssl/certs/ca-certificates.crt`
- Version basis: usr/share/opkg/info/ca-certificates.control 'Version: NSS.3.78.RTM'; CA bundle taken from Mozilla NSS 3.78; the version is the NSS release

### cifx-toolkit @ 1.2.0.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libcifXToolkit.so.1.2.0.0`
- Version basis: usr/share/opkg/info/cifxtoolkit.control 'Version: 1.2.0.0'; 'cifX Toolkit 1.2.0.0' in usr/lib/libcifXToolkit.so.1.2.0.0

### codesys-control @ 3.5.17.30  (third-party, executable, confidence high)
- Files: `usr/lib/libCmpBlkDrvUdp.so.5.17.3.0`, `usr/lib/libcds3sys.so`, `usr/lib/libCmpBlkDrvTcp.so.5.17.3.0`, `usr/lib/libCmpXMLParser.so.5.17.3.0`, `usr/lib/libCmpBlkDrvCom.so.5.17.3.0`, `usr/bin/codesys3`, `usr/share/codesys3/3S.default.dat`, `usr/share/codesys3/3S.0x1204.dat`, `usr/share/codesys3/3S.0x120D.dat`, `usr/share/codesys3/3S.0x1205.dat`, `usr/share/codesys3/3S.0x120E.dat`, `usr/share/codesys3/3S.0x1206.dat`
- Version basis: usr/share/opkg/info/codesys3.control 'Version: 3.5.17.3.0'; 'CODESYS Control' and '3.5.17.30' in usr/bin/codesys3; component libraries usr/lib/lib*.so.5.17.3.0

### codesys-v2-runtime @ 2.4.7.51.1  (third-party, executable, confidence medium)
- Files: `usr/sbin/plclinux_rt`, `home/codesys2_skel/fontz/truetype/Times New Roman.ttf`, `home/codesys2_skel/fontz/truetype/Ariali.ttf`, `home/codesys2_skel/error_ini.xml`, `home/codesys2_skel/fontz/truetype/Arialb.ttf`, `etc/rts3s.cfg`, `home/codesys2_skel/fontz/truetype/Arialz.ttf`, `home/codesys2_skel/fontz/truetype/Arial.ttf`, `home/codesys2_skel/fontz/truetype/Courier.ttf`, `home/codesys2_skel/fontz/truetype/Courieri.ttf`, `home/codesys2_skel/fontz/truetype/Times New Romani.ttf`, `home/codesys2_skel/fontz/truetype/Courierb.ttf`
- Version basis: usr/share/opkg/info/plclinuxrt.control 'Version: 2.4.7.51.1'; usr/sbin/plclinux_rt states '[runtime port v1 (2.4.7.56+)]' (runtime port version) while the opkg version is 2.4.7.51.1

### codesys-v2-webserver @ 1.1.9.22  (third-party, executable, confidence medium)
- Files: `usr/sbin/webserver`, `var/www/webvisu/webvisu.htm`, `etc/init.d/codesys_webserver`, `etc/webserver_conf.xml`, `etc/init.d/generate_password`
- Version basis: usr/share/opkg/info/plclinuxrt-webserver.control 'Version: 1.1.9.22'; '3S-Smart' strings in usr/sbin/webserver (CoDeSys 2 web visualisation server)

### coreutils @ 8.31  (third-party, executable, confidence high)
- Files: `usr/bin/cp`, `usr/bin/du`
- Version basis: usr/share/opkg/info/coreutils.control 'Version: 8.31'

### cpufrequtils @ 008  (third-party, executable, confidence high)
- Files: `usr/bin/cpufreq-info`, `usr/lib/libcpufreq.so.0.0.0`, `usr/bin/cpufreq-set`
- Version basis: usr/share/opkg/info/cpufrequtils.control 'Version: 008'

### curl @ 7.81.0  (third-party, executable, confidence high)
- Files: `usr/bin/curl`, `usr/lib/libcurl.so.4.7.0`
- Version basis: usr/share/opkg/info/libcurl.control 'Version: 7.81.0'; 'curl/7.81.0' in usr/bin/curl and 'libcurl/7.81.0' in usr/lib/libcurl.so.4.7.0

### daemonize @ 1.4  (third-party, executable, confidence high)
- Files: `usr/sbin/daemonize`
- Version basis: usr/share/opkg/info/daemonize.control 'Version: 1.4'

### dbus @ 1.12.20  (third-party, executable, confidence high)
- Files: `usr/bin/dbus-send`, `usr/libexec/dbus-daemon-launch-helper`, `usr/lib/libdbus-1.so.3.19.13`, `usr/bin/dbus-uuidgen`, `usr/bin/dbus-daemon`, `usr/bin/dbus-cleanup-sockets`, `usr/bin/dbus-run-session`, `usr/bin/dbus-launch`, `usr/bin/dbus-monitor`, `usr/share/dbus-1/session.conf`, `usr/share/dbus-1/system.conf`, `etc/init.d/dbus`
- Version basis: usr/share/opkg/info/dbus.control 'Version: 1.12.20'

### dbus-glib @ 0.104  (third-party, shared-library, confidence high)
- Files: `usr/lib/libdbus-glib-1.so.2.3.2`
- Version basis: usr/share/opkg/info/dbus-glib.control 'Version: 0.104'

### dnsmasq @ 2.83  (third-party, executable, confidence high)
- Files: `usr/sbin/dnsmasq`, `etc/dnsmasq.conf`, `etc/init.d/dnsmasq`
- Version basis: usr/share/opkg/info/dnsmasq.control 'Version: 2.83'

### dosfstools @ 4.1  (third-party, executable, confidence high)
- Files: `usr/sbin/mkfs.fat`, `usr/sbin/fsck.fat`, `usr/sbin/fatlabel`
- Version basis: usr/share/opkg/info/dosfstools.control 'Version: 4.1'

### dropbear @ 2022.82  (third-party, executable, confidence high)
- Files: `usr/bin/dbclient`, `usr/bin/scp`, `usr/bin/dropbearkey`, `usr/sbin/dropbear`, `etc/dropbear/dropbear.conf`, `etc/dropbear/dropbear_rsa_host_key`, `etc/init.d/dropbear`, `etc/dropbear/dropbear_ecdsa_host_key`, `etc/dropbear/dropbear_dss_host_key`, `etc/config-tools/backup-restore/backup_dropbear_host_keys`
- Version basis: usr/share/opkg/info/dropbear.control 'Version: 2022.82'; 'SSH-2.0-dropbear_2022.82' in usr/bin/dbclient

### dt-utils @ 2019.01.0  (third-party, executable, confidence high)
- Files: `usr/bin/fdtdump`, `usr/lib/libdt-utils.so.4.0.0`, `usr/bin/barebox-state`
- Version basis: usr/share/opkg/info/dt-utils.control 'Version: 2019.01.0'

### e2fsprogs @ 1.45.6  (third-party, executable, confidence high)
- Files: `usr/sbin/tune2fs`, `usr/sbin/e2label`, `usr/lib/libcom_err.so.2.1`, `usr/lib/libext2fs.so.2.4`, `usr/sbin/e2fsck`, `usr/sbin/resize2fs`, `usr/sbin/mke2fs`, `usr/lib/libe2p.so.2.3`, `etc/mke2fs.conf`
- Version basis: usr/share/opkg/info/e2fsprogs.control 'Version: 1.45.6'

### ebtables @ 2.0.10-4  (third-party, executable, confidence high)
- Files: `usr/lib/libebt_802_3.so`, `usr/lib/libebt_stp.so`, `usr/lib/libebt_standard.so`, `usr/lib/libebt_redirect.so`, `usr/lib/libebt_nflog.so`, `usr/lib/libebt_vlan.so`, `usr/sbin/ebtables`, `usr/lib/libebtable_nat.so`, `usr/lib/libebt_nat.so`, `usr/lib/libebtc.so`, `usr/lib/libebtable_filter.so`, `usr/sbin/ebtables-restore`
- Version basis: usr/share/opkg/info/ebtables.control 'Version: 2.0.10+4'; 'ebtables v2.0.10-4 (December 2011)' in usr/lib/libebtc.so

### eclipse-tahu-sparkplug-b @ 0.9a  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libsparkplug_b.so`
- Version basis: usr/share/opkg/info/libsparkplug.control 'Version: 0.9a'; Sparkplug B C library (Eclipse Tahu) used by usr/bin/dataagent

### elfutils @ 0.180  (third-party, shared-library, confidence high)
- Files: `usr/lib/libelf-0.180.so`
- Version basis: usr/share/opkg/info/libelf.control 'Version: 0.180'

### es6-promise @ 4.2.4  (third-party, web-asset, confidence high)
- Files: `var/www/wbm/pfc.js`
- Version basis: banner '@overview es6-promise ... @version v4.2.4+314e4831' in var/www/wbm/pfc.js

### ethtool @ 5.7  (third-party, executable, confidence high)
- Files: `usr/sbin/ethtool`
- Version basis: usr/share/opkg/info/ethtool.control 'Version: 5.7'

### expat @ 2.4.7  (third-party, shared-library, confidence high)
- Files: `usr/lib/libexpat.so.1.8.7`, `usr/lib/libCmpXMLParser.so.5.17.3.0`
- Version basis: usr/share/opkg/info/expat.control 'Version: 2.4.7'; 'expat_2.4.7' in usr/lib/libexpat.so.1.8.7; a second copy 'expat_2.4.1' is statically linked into the CODESYS component usr/lib/libCmpXMLParser.so.5.17.3.0

### findutils @ 4.7.0  (third-party, executable, confidence high)
- Files: `usr/bin/find`
- Version basis: usr/share/opkg/info/findutils.control 'Version: 4.7.0'

### flex @ 2.5.39  (third-party, shared-library, confidence high)
- Files: `usr/lib/libfl.so.2.0.0`
- Version basis: usr/share/opkg/info/flex.control 'Version: 2.5.39'

### fuse @ 3.4.1  (third-party, executable, confidence high)
- Files: `usr/bin/fusermount3`, `usr/sbin/mount.fuse3`, `usr/lib/libfuse3.so.3.4.1`, `usr/lib/udev/rules.d/99-fuse3.rules`
- Version basis: usr/share/opkg/info/fuse3.control 'Version: 3.4.1'; build path '/fuse-3.4.1/lib/fuse.c' in usr/lib/libfuse3.so.3.4.1

### gcc @ 9.2.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libgcc_s.so.1`, `usr/lib/libstdc++.so.6.0.28`
- Version basis: usr/share/opkg/info/gcclibs.control 'Version: 9.2.1'; 'GCC: (GNU) 9.2.1 20191025' in kernel module .comment sections; libstdc++.so.6.0.28

### gdb @ 9.2  (third-party, executable, confidence high)
- Files: `usr/bin/gdbserver`
- Version basis: usr/share/opkg/info/gdbserver.control 'Version: 9.2'; build paths '/gdbserver-9.2/gdb/gdbserver/...' in usr/bin/gdbserver

### glib @ 2.64.4  (third-party, shared-library, confidence high)
- Files: `usr/lib/libgobject-2.0.so.0.6400.4`, `usr/lib/libgio-2.0.so.0.6400.4`, `usr/bin/gdbus`, `usr/lib/libgmodule-2.0.so.0.6400.4`, `usr/lib/libglib-2.0.so.0.6400.4`, `usr/lib/libgthread-2.0.so.0.6400.4`
- Version basis: usr/share/opkg/info/glib.control 'Version: 2.64.4'; 'glib-2.64.4' build paths in usr/lib/libglib-2.0.so.0.6400.4

### glibc @ 2.30  (third-party, shared-library, confidence high)
- Files: `usr/lib/librt-2.30.so`, `usr/lib/libdl-2.30.so`, `usr/lib/libnss_dns-2.30.so`, `usr/bin/locale`, `usr/bin/iconv`, `usr/lib/libm-2.30.so`, `usr/lib/libthread_db-1.0.so`, `usr/lib/libcrypt-2.30.so`, `usr/lib/libnss_hesiod-2.30.so`, `usr/lib/libnss_files-2.30.so`, `usr/lib/gconv/ISO8859-15.so`, `usr/lib/gconv/gconv-modules`
- Version basis: usr/share/opkg/info/glibc.control 'Version: 2.23' (packages glibc ldd locales); 'GNU C Library (GNU libc) stable release version 2.30.' in usr/lib/libc-2.30.so; the opkg control file says 'Version: 2.23' but every installed file is *-2.30.so, so 2.30 is used; locale-archive (package locales) and the ptxdist ldd script (package ldd 2.7) are folded in

### gmp @ 6.1.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/libgmp.so.10.3.2`
- Version basis: usr/share/opkg/info/libgmp.control 'Version: 6.1.2'

### grpc @ 1.44.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libgpr.so.22.0.0`, `usr/lib/libgrpc++.so.1.44.0`, `usr/lib/libgrpc.so.22.0.0`, `usr/lib/libupb.so.22.0.0`, `usr/lib/libaddress_sorting.so.22.0.0`
- Version basis: usr/share/opkg/info/grpc.control 'Version: 1.44.0'; build paths 'build-target/grpc-1.44.0/...' in usr/lib/libgrpc.so.22.0.0

### gzip @ 1.10  (third-party, executable, confidence high)
- Files: `usr/bin/gzip`
- Version basis: usr/share/opkg/info/gzip.control 'Version: 1.10'

### hasher @ 1.2.0  (third-party, web-asset, confidence high)
- Files: `var/www/wbm/pfc.js`
- Version basis: banner 'Hasher <http://github.com/millermedeiros/hasher> ... @version 1.2.0' in var/www/wbm/pfc.js

### htop @ 2.2.0  (third-party, executable, confidence high)
- Files: `usr/bin/htop`
- Version basis: usr/share/opkg/info/htop.control 'Version: 2.2.0'

### iperf @ 2.0.13  (third-party, executable, confidence high)
- Files: `usr/bin/iperf`
- Version basis: usr/share/opkg/info/iperf.control 'Version: 2.0.13'

### iproute2 @ 5.7.0  (third-party, executable, confidence high)
- Files: `usr/lib/tc/pareto.dist`, `usr/lib/tc/normal.dist`, `usr/lib/tc/experimental.dist`, `usr/lib/tc/paretonormal.dist`, `usr/sbin/bridge`, `usr/sbin/ip`, `usr/sbin/tc`, `etc/iproute2/rt_realms`, `etc/iproute2/rt_protos`, `etc/iproute2/rt_scopes`, `etc/iproute2/group`, `etc/iproute2/nl_protos`
- Version basis: usr/share/opkg/info/iproute2.control 'Version: 5.7.0'

### iptables @ 1.8.3  (third-party, executable, confidence high)
- Files: `usr/lib/libipt_LOG.so`, `usr/lib/libipt_realm.so`, `usr/lib/libxt_LED.so`, `usr/lib/libip4tc.so.2.0.0`, `usr/lib/libxt_tos.so`, `usr/lib/libipt_ECN.so`, `usr/lib/libxt_NFQUEUE.so`, `usr/lib/libxt_addrtype.so`, `usr/lib/libxt_pkttype.so`, `usr/lib/libxt_NOTRACK.so`, `usr/lib/libxt_CLASSIFY.so`, `usr/lib/libxt_length.so`
- Version basis: usr/share/opkg/info/iptables.control 'Version: 1.8.3'

### ipwatchd @ 1.2.1  (third-party, executable, confidence high)
- Files: `usr/sbin/ipwatchd-script`, `usr/sbin/ipwatchd`, `etc/init.d/ipwatchd`, `etc/ipwatchd.conf`
- Version basis: usr/share/opkg/info/ipwatchd.control 'Version: 1.2.1'

### jquery @ 3.3.1  (third-party, web-asset, confidence high)
- Files: `var/www/wbm/pfc.js`
- Version basis: banner 'jQuery JavaScript Library v3.3.1' (includes 'Sizzle CSS Selector Engine v2.3.3') in the webpack bundle var/www/wbm/pfc.js

### js-cookie @ 2.2.1  (third-party, web-asset, confidence high)
- Files: `var/www/wbm/pfc.js`
- Version basis: banner 'JavaScript Cookie v2.2.1' in var/www/wbm/pfc.js

### js-signals @ 1.0.0  (third-party, web-asset, confidence high)
- Files: `var/www/wbm/pfc.js`
- Version basis: banner 'JS Signals ... Version: 1.0.0 - Build: 268' and VERSION:"1.0.0" in var/www/wbm/pfc.js

### jsoncpp @ 1.9.3  (third-party, static, confidence medium)
- Files: `etc/config-tools/vpncfg`, `usr/share/licenses/oss/license.jsoncpp_1.9.3.txt`
- Version basis: usr/share/opkg/info/jsoncpp.control 'Version: 1.9.3'; Json::Value code statically linked into etc/config-tools/vpncfg; the opkg package only installs the licence file

### kmod @ 27  (third-party, executable, confidence high)
- Files: `usr/lib/libkmod.so.2.3.5`, `usr/bin/kmod`
- Version basis: usr/share/opkg/info/libkmod.control 'Version: 27'

### less @ 530  (third-party, executable, confidence high)
- Files: `usr/bin/less`
- Version basis: usr/share/opkg/info/less.control 'Version: 530'

### libarchive @ 3.3.3  (third-party, executable, confidence high)
- Files: `usr/lib/libarchive.so.13.3.3`
- Version basis: usr/share/opkg/info/libarchive.control 'Version: 3.3.3'; 'libarchive 3.3.3' in usr/lib/libarchive.so.13.3.3

### libbpf @ 0.2.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libbpf.so.0.2.0`
- Version basis: usr/share/opkg/info/libbpf.control 'Version: 0.2.0'

### libbridge @ 1.5.0  (third-party, static, confidence medium)
- Files: `usr/bin/netconfd`, `usr/share/licenses/oss/license.libbridge_1.5.0.txt`
- Version basis: usr/share/opkg/info/libbridge.control 'Version: 1.5.0'; br_add_bridge etc. statically linked into usr/bin/netconfd; the opkg package only installs the licence file

### libbsd @ 0.8.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/libbsd.so.0.8.2`
- Version basis: usr/share/opkg/info/libbsd.control 'Version: 0.8.2'

### libcap @ 2.41  (third-party, shared-library, confidence high)
- Files: `usr/lib/libcap.so.2.41`, `usr/sbin/getpcaps`, `usr/sbin/capsh`
- Version basis: usr/share/opkg/info/libcap.control 'Version: 2.41'

### libcgroup @ 0.41  (third-party, executable, confidence high)
- Files: `usr/bin/lscgroup`, `usr/bin/cgexec`, `usr/lib/libcgroup.so.1.0.41`, `usr/bin/lssubsys`, `usr/bin/cgclassify`, `usr/sbin/cgconfigparser`, `etc/cgrules.conf`, `etc/cgconfig.conf`, `etc/init.d/cgroupsconfig`
- Version basis: usr/share/opkg/info/libcgroup.control 'Version: 0.41'

### libconfig @ 1.7.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/libconfig.so.11.0.2`
- Version basis: usr/share/opkg/info/libconfig.control 'Version: 1.7.2'

### libffi @ 3.3  (third-party, shared-library, confidence high)
- Files: `usr/lib/libffi.so.7.1.0`
- Version basis: usr/share/opkg/info/libffi.control 'Version: 3.3'

### libgcrypt @ 1.8.5  (third-party, shared-library, confidence high)
- Files: `usr/lib/libgcrypt.so.20.2.5`
- Version basis: usr/share/opkg/info/libgcrypt.control 'Version: 1.8.5'; 'Libgcrypt 1.8.5' in usr/lib/libgcrypt.so.20.2.5

### libgpg-error @ 1.36  (third-party, shared-library, confidence high)
- Files: `usr/lib/libgpg-error.so.0.27.0`
- Version basis: usr/share/opkg/info/libgpg-error.control 'Version: 1.36'

### libmnl @ 1.0.4  (third-party, shared-library, confidence high)
- Files: `usr/lib/libmnl.so.0.2.0`
- Version basis: usr/share/opkg/info/libmnl.control 'Version: 1.0.4'

### libmodbus @ 3.0.5  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libmodbus.so.750.0.39`
- Version basis: usr/share/opkg/info/libmodbus.control 'Version: 3.0.5'; WAGO-patched fork: library file usr/lib/libmodbus.so.750.0.39 (SONAME is not the upstream one)

### libmodbus-tglx @ 0.9.20  (third-party, shared-library, confidence high)
- Files: `usr/lib/libModbus-0.9.20.so.1.0.19`
- Version basis: usr/share/opkg/info/libmodbus-tglx.control 'Version: 0.9.20'; usr/lib/libModbus-0.9.20.so.1.0.19

### libnet @ 1.1.6  (third-party, shared-library, confidence high)
- Files: `usr/lib/libnet.so.1.7.0`
- Version basis: usr/share/opkg/info/libnet.control 'Version: 1.1.6'

### libnftnl @ 1.1.3  (third-party, shared-library, confidence high)
- Files: `usr/lib/libnftnl.so.11.1.0`
- Version basis: usr/share/opkg/info/libnftnl.control 'Version: 1.1.3'

### libnl @ 3.5.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libnl-idiag-3.so.200.26.0`, `usr/lib/libnl-xfrm-3.so.200.26.0`, `usr/lib/libnl-nf-3.so.200.26.0`, `usr/lib/libnl-genl-3.so.200.26.0`, `usr/lib/libnl-3.so.200.26.0`, `usr/lib/libnl-route-3.so.200.26.0`, `etc/libnl/classid`, `etc/libnl/pktloc`
- Version basis: usr/share/opkg/info/libnl3.control 'Version: 3.5.0'; symbol version 'libnl_3_5' in usr/lib/libnl-3.so.200.26.0

### libnsl @ 1.2.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libnsl.so.2.0.0`
- Version basis: usr/share/opkg/info/libnsl.control 'Version: 1.2.0'

### libpcap @ 1.10.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libpcap.so.1.10.1`
- Version basis: usr/share/opkg/info/libpcap.control 'Version: 1.10.1'; 'libpcap version 1.10.1' in usr/lib/libpcap.so.1.10.1

### libqmi @ 1.24.4  (third-party, executable, confidence high)
- Files: `usr/lib/libqmi-glib.so.5.6.0`
- Version basis: usr/share/opkg/info/libqmi.control 'Version: 1.24.4'

### libsocketcan @ 0.0.11  (third-party, shared-library, confidence high)
- Files: `usr/lib/libsocketcan.so.2.3.0`
- Version basis: usr/share/opkg/info/libsocketcan.control 'Version: 0.0.11'

### libssh2 @ 1.9.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libssh2.so.1.0.1`
- Version basis: usr/share/opkg/info/libssh2.control 'Version: 1.9.0'; 'libssh2_1.9.0' in usr/lib/libssh2.so.1.0.1

### libtirpc @ 1.2.6  (third-party, shared-library, confidence high)
- Files: `usr/lib/libtirpc.so.3.0.0`, `etc/netconfig`
- Version basis: usr/share/opkg/info/libtirpc.control 'Version: 1.2.6'

### libuio @ 0.2.8  (third-party, shared-library, confidence high)
- Files: `usr/lib/libuio.so.2.2.0`, `usr/bin/lsuio`
- Version basis: usr/share/opkg/info/libuio.control 'Version: 0.2.8'

### libusb @ 1.0.23  (third-party, shared-library, confidence high)
- Files: `usr/lib/libusb-1.0.so.0.2.0`
- Version basis: usr/share/opkg/info/libusb.control 'Version: 1.0.23'

### libxml2 @ 2.9.13  (third-party, shared-library, confidence high)
- Files: `usr/lib/libxml2.so.2.9.13`
- Version basis: usr/share/opkg/info/libxml2.control 'Version: 2.9.13'

### libxslt @ 1.1.33  (third-party, shared-library, confidence high)
- Files: `usr/lib/libxslt.so.1.1.33`, `usr/lib/libexslt.so.0.8.20`
- Version basis: usr/share/opkg/info/libxslt.control 'Version: 1.1.33'

### lighttpd @ 1.4.64  (third-party, executable, confidence high)
- Files: `usr/lib/lighttpd/mod_access.so`, `usr/lib/lighttpd/mod_accesslog.so`, `usr/lib/lighttpd/mod_authn_file.so`, `usr/lib/lighttpd/mod_extforward.so`, `usr/lib/lighttpd/mod_auth.so`, `usr/lib/lighttpd/mod_scgi.so`, `usr/lib/lighttpd/mod_indexfile.so`, `usr/lib/lighttpd/mod_vhostdb.so`, `usr/lib/lighttpd/mod_expire.so`, `usr/lib/lighttpd/mod_fastcgi.so`, `usr/lib/lighttpd/mod_redirect.so`, `usr/lib/lighttpd/mod_deflate.so`
- Version basis: usr/share/opkg/info/lighttpd.control 'Version: 1.4.64'

### linux @ 5.15.19  (third-party, kernel, confidence high)
- Files: `boot/linux`
- Version basis: usr/share/opkg/info/kernel.control 'Version: 5.15.19' (packages kernel-modules kernel); legacy uImage name 'Linux-5.15.19-rt29w04.00.01' at boot/linux+0x20; module directory usr/lib/modules/5.15.19-rt29w04.00.01 (PREEMPT_RT patch rt29); kernel-modules package (14 upstream .ko) folded in

### linux-pam @ 1.5.2  (third-party, executable, confidence high)
- Files: `usr/sbin/unix_chkpwd`, `usr/lib/libpam.so.0.85.1`, `usr/lib/security/pam_unix.so`, `usr/sbin/unix_update`, `usr/lib/security/pam_deny.so`, `usr/lib/security/pam_pwhistory.so`, `usr/lib/security/pam_access.so`, `usr/lib/security/pam_warn.so`, `usr/lib/libpamc.so.0.82.1`, `usr/lib/security/pam_permit.so`, `usr/lib/libpam_misc.so.0.82.1`, `usr/lib/security/pam_rootok.so`
- Version basis: usr/share/opkg/info/pam.control 'Version: 1.5.2'

### logrotate @ 3.15.0  (third-party, executable, confidence high)
- Files: `usr/sbin/logrotate`, `etc/logrotate.conf`, `etc/logrotate.d/wagolog.conf`
- Version basis: usr/share/opkg/info/logrotate.control 'Version: 3.15.0'

### lsof @ 4.91  (third-party, executable, confidence high)
- Files: `usr/bin/lsof`
- Version basis: usr/share/opkg/info/lsof.control 'Version: 4.91+dfsg'

### mii-diag @ 2.11  (third-party, executable, confidence high)
- Files: `usr/sbin/mii-diag`
- Version basis: usr/share/opkg/info/mii-diag.control 'Version: 2.11'

### mosquitto @ 1.6.7  (third-party, executable, confidence high)
- Files: `usr/bin/mosquitto_sub`, `usr/lib/libmosquitto.so.1.6.7`, `usr/bin/mosquitto_pub`
- Version basis: usr/share/opkg/info/mosquitto.control 'Version: 1.6.7'

### mtd-utils @ 2.1.1  (third-party, executable, confidence high)
- Files: `usr/sbin/ubiformat`, `usr/sbin/nandwrite`, `usr/sbin/flashcp`, `usr/sbin/mkfs.ubifs`, `usr/sbin/ubirmvol`, `usr/sbin/ubinfo`, `usr/sbin/mkfs.jffs2`, `usr/sbin/ubimkvol`, `usr/sbin/ubiattach`, `usr/sbin/flash_unlock`, `usr/sbin/nanddump`, `usr/sbin/jffs2dump`
- Version basis: usr/share/opkg/info/mtd-utils.control 'Version: 2.1.1'

### nano @ 2.9.8  (third-party, executable, confidence high)
- Files: `usr/bin/nano`
- Version basis: usr/share/opkg/info/nano.control 'Version: 2.9.8'

### ncurses @ 6.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/libncursesw.so.6.2`, `usr/share/terminfo/x/xterm-xfree86`, `usr/share/terminfo/x/xterm`, `usr/share/terminfo/v/vt220`, `usr/share/terminfo/a/ansi`, `usr/share/terminfo/d/dumb`, `usr/share/terminfo/x/xterm-color`, `usr/share/terminfo/s/screen-256color`, `usr/share/terminfo/s/screen`, `usr/share/terminfo/x/xterm-256color`, `usr/share/terminfo/l/linux`, `usr/share/terminfo/v/vt100`
- Version basis: usr/share/opkg/info/ncurses.control 'Version: 6.2'; 'ncurses 6.2.20200212' in usr/lib/libncursesw.so.6.2

### net-snmp @ 5.9.1  (third-party, executable, confidence high)
- Files: `usr/bin/snmpstatus`, `usr/bin/snmpbulkwalk`, `usr/lib/libnetsnmptrapd.so.40.1.0`, `usr/bin/snmptrap`, `usr/lib/libnetsnmpmibs.so.40.1.0`, `usr/lib/libnetsnmpagent.so.40.1.0`, `usr/lib/libnetsnmphelpers.so.40.1.0`, `usr/bin/snmpset`, `usr/bin/snmpvacm`, `usr/bin/snmptable`, `usr/bin/snmpbulkget`, `usr/bin/snmpget`
- Version basis: usr/share/opkg/info/net-snmp.control 'Version: 5.9.1'

### netkit-ftp @ 0.17  (third-party, executable, confidence high)
- Files: `usr/bin/ftp`
- Version basis: usr/share/opkg/info/netkit-ftp.control 'Version: 0.17'

### nfs-utils @ 2.2.1  (third-party, executable, confidence high)
- Files: `var/lib/nfs/rmtab`, `usr/sbin/showmount`, `usr/sbin/nfsiostat`, `var/lib/nfs/state`, `usr/sbin/start-statd`, `usr/sbin/nfsstat`, `var/lib/nfs/etab`, `usr/sbin/mount.nfs`, `usr/sbin/rpc.statd`, `usr/sbin/sm-notify`
- Version basis: usr/share/opkg/info/nfsutils.control 'Version: 2.2.1'

### nlohmann-json @ 3.10.4  (third-party, static, confidence medium)
- Files: `usr/bin/netconfd`, `usr/lib/libnetconf.so.1.1.0`, `usr/bin/ledserverd`, `usr/lib/libdiagnostic.so`, `usr/share/licenses/oss/license.nlohmann-json_3.10.4.txt`
- Version basis: usr/share/opkg/info/nlohmann-json.control 'Version: 3.10.4'; header-only library; 'nlohmann' type names compiled into usr/bin/netconfd, usr/lib/libnetconf.so.1.1.0 and others; the opkg package only installs the licence file

### ntfs-3g @ 2017.3.23  (third-party, executable, confidence high)
- Files: `usr/bin/ntfs-3g.probe`, `usr/bin/lowntfs-3g`, `usr/bin/ntfs-3g`, `usr/lib/libntfs-3g.so.88.0.0`
- Version basis: usr/share/opkg/info/ntfs-3g.control 'Version: 2017.3.23'

### ntpclient @ 365  (third-party, executable, confidence high)
- Files: `usr/sbin/adjtimex`, `usr/sbin/ntpclient`, `etc/init.d/ntpclient`, `etc/ntpclient.conf`
- Version basis: usr/share/opkg/info/ntpclient.control 'Version: 365'

### openssh @ 8.9p1  (third-party, executable, confidence high)
- Files: `usr/bin/ssh-keygen`, `usr/sbin/sftp-server`, `usr/bin/ssh`, `etc/ssh/ssh_config`
- Version basis: usr/share/opkg/info/openssh.control 'Version: 8.9p1'; 'OpenSSH_8.9p1' in usr/bin/ssh

### openssl @ 1.1.1n  (third-party, shared-library, confidence high)
- Files: `usr/bin/openssl`, `usr/lib/libcrypto.so.1.1`, `usr/lib/libssl.so.1.1`, `usr/lib/ssl/openssl.cnf`
- Version basis: usr/share/opkg/info/openssl.control 'Version: 1.1.1n'; 'OpenSSL 1.1.1n  15 Mar 2022' in usr/lib/libcrypto.so.1.1

### openvpn @ 2.5.5  (third-party, executable, confidence high)
- Files: `usr/sbin/openvpn`
- Version basis: usr/share/opkg/info/openvpn.control 'Version: 2.5.5'

### opkg @ 0.4.1  (third-party, executable, confidence high)
- Files: `usr/bin/opkg`, `usr/lib/libopkg.so.1.0.0`, `usr/share/opkg/intercept/update-modules`, `etc/opkg/opkg.conf`, `usr/share/opkg/intercept/depmod`, `usr/share/opkg/intercept/ldconfig`
- Version basis: usr/share/opkg/info/opkg.control 'Version: 0.4.1'

### passwdqc @ 2.0.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/security/pam_passwdqc.so`, `usr/lib/libpasswdqc.so.1`
- Version basis: usr/share/opkg/info/passwdqc.control 'Version: 2.0.2'

### pcre @ 8.44  (third-party, shared-library, confidence high)
- Files: `usr/lib/libpcre.so.1.2.12`
- Version basis: usr/share/opkg/info/libpcre.control 'Version: 8.44'; '8.44 2020-02-12' in usr/lib/libpcre.so.1.2.12

### pcre2 @ 10.35  (third-party, static, confidence high)
- Files: `usr/bin/php7-cgi`
- Version basis: '10.35 2020-05-09' and php_pcre2_* symbols in usr/bin/php7-cgi (PHP's bundled PCRE2)

### php @ 7.4.28  (third-party, executable, confidence high)
- Files: `usr/bin/php7-cgi`, `etc/php7/php.ini`
- Version basis: usr/share/opkg/info/php7.control 'Version: 7.4.28'; build paths 'build-target/php-7.4.28/...' and 'Zend Engine v3.4.0' in usr/bin/php7-cgi

### php-pecl-pam @ 2.2.3  (third-party, shared-library, confidence high)
- Files: `usr/lib/php/pam.so`
- Version basis: usr/share/opkg/info/php-pam.control 'Version: 2.2.3'

### popt @ 1.16  (third-party, shared-library, confidence high)
- Files: `usr/lib/libpopt.so.0.0.0`
- Version basis: usr/share/opkg/info/libpopt.control 'Version: 1.16'

### portmap @ 6.0  (third-party, executable, confidence high)
- Files: `usr/sbin/portmap`, `etc/init.d/portmapd`
- Version basis: usr/share/opkg/info/portmap.control 'Version: 6.0'

### ppp @ 2.4.8  (third-party, executable, confidence high)
- Files: `usr/lib/pppd/2.4.8/passprompt.so`, `usr/sbin/pppd`, `usr/sbin/pppdump`, `usr/lib/pppd/2.4.8/rp-pppoe.so`, `usr/sbin/pppstats`, `usr/bin/pon`, `usr/lib/pppd/2.4.8/passwordfd.so`, `usr/lib/pppd/2.4.8/winbind.so`, `usr/lib/pppd/2.4.8/radattr.so`, `usr/lib/pppd/2.4.8/pppoatm.so`, `usr/lib/pppd/2.4.8/radius.so`, `usr/lib/pppd/2.4.8/radrealms.so`
- Version basis: usr/share/opkg/info/ppp.control 'Version: 2.4.8'

### procps-ng @ 3.3.16  (third-party, executable, confidence high)
- Files: `usr/bin/ps`, `usr/lib/libprocps.so.8.0.2`, `usr/bin/top`
- Version basis: usr/share/opkg/info/procps.control 'Version: 3.3.16'

### protobuf @ 3.19.4  (third-party, shared-library, confidence high)
- Files: `usr/lib/libprotobuf-lite.so.3.19.4.0`
- Version basis: usr/share/opkg/info/protobuf.control 'Version: 3.19.4'; 'protobuf-cpp-3.19.4' build path in usr/lib/libprotobuf-lite.so.3.19.4.0

### ptxdist @ 2020.08.0  (third-party, image, confidence high)
- Files: `usr/lib/os-release`, `usr/lib/init/rc-once.sh`, `etc/init.d/networking`, `etc/resolv.conf`
- Version basis: usr/share/opkg/info/os-release.control 'Version: 1.0' (packages initmethod-bbinit machine-id os-release rc-once rootfs usr-rootfs); usr/lib/os-release 'NAME=PTXdist', 'VERSION="2020.08.0"', 'PRETTY_NAME="PTXdist / WAGO-PFC"'; PTXdist generic root file system packages (rootfs, usr-rootfs, initmethod-bbinit, rc-once, machine-id) folded in

### pure-ftpd @ 1.0.47  (third-party, executable, confidence high)
- Files: `usr/sbin/pure-ftpd`, `etc/init.d/pureftpd`, `etc/pure-ftpd.conf`
- Version basis: usr/share/opkg/info/pureftpd.control 'Version: 1.0.47'

### pv @ 1.6.6  (third-party, executable, confidence high)
- Files: `usr/bin/pv`
- Version basis: usr/share/opkg/info/pv.control 'Version: 1.6.6'

### qflash @ 1.0.9  (third-party, executable, confidence medium)
- Files: `usr/bin/qflash/qflash`, `usr/bin/qflash/readme`
- Version basis: usr/share/opkg/info/qflash.control 'Version: 1.0.9'; Quectel modem firmware flashing tool (opkg Maintainer "Qualcomm"); bundles TinyXML (tinyxml.cpp strings)

### rauc @ 1.2  (third-party, executable, confidence high)
- Files: `usr/bin/rauc`, `usr/share/dbus-1/system.d/de.pengutronix.rauc.conf`, `usr/share/dbus-1/system-services/de.pengutronix.rauc.service`, `usr/libexec/rauc-service.sh`, `usr/sbin/rauc_failsafe.sh`, `etc/rauc/system.conf.pfcv1`, `etc/rauc/system.conf.pfcv2`, `etc/rauc/system.conf.pfcv3`, `etc/rauc/ca.cert.pem`
- Version basis: usr/share/opkg/info/rauc.control 'Version: 1.2'

### re2 @ 2022-02-01  (third-party, shared-library, confidence high)
- Files: `usr/lib/libre2.so.9.0.0`
- Version basis: usr/share/opkg/info/re2.control 'Version: 2022+02+01'

### readline @ 8.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libreadline.so.8.0`, `etc/inputrc`
- Version basis: usr/share/opkg/info/readline.control 'Version: 8.0'

### rpcbind @ 1.2.5  (third-party, executable, confidence high)
- Files: `usr/sbin/rpcbind`
- Version basis: usr/share/opkg/info/rpcbind.control 'Version: 1.2.5'

### sed @ 4.7  (third-party, executable, confidence high)
- Files: `usr/bin/sed`
- Version basis: usr/share/opkg/info/sed.control 'Version: 4.7'

### setserial @ 2.17  (third-party, executable, confidence high)
- Files: `usr/bin/setserial`
- Version basis: usr/share/opkg/info/setserial.control 'Version: 2.17'

### shadow @ 4.8.1  (third-party, executable, confidence high)
- Files: `usr/sbin/useradd`, `usr/sbin/groupadd`, `usr/sbin/sulogin`, `usr/bin/passwd`, `usr/sbin/usermod`, `usr/sbin/groupmod`, `usr/bin/login`, `usr/sbin/nologin`, `usr/sbin/userdel`, `usr/sbin/groupdel`, `usr/bin/su`, `usr/bin/groups`
- Version basis: usr/share/opkg/info/shadow.control 'Version: 4.8.1'

### spawn-fcgi @ 1.6.4  (third-party, executable, confidence high)
- Files: `usr/bin/spawn-fcgi`
- Version basis: usr/share/opkg/info/spawn-fcgi.control 'Version: 1.6.4'

### sqlite @ 3.28.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libsqlite3.so.0.8.6`, `usr/bin/codesys3`
- Version basis: usr/share/opkg/info/sqlite.control 'Version: 3280000'; '3.28.0' and source id '2019-04-16 19:49:53 884b4b7e...' in usr/lib/libsqlite3.so.0.8.6; a second copy with source id '2020-08-14 13:23:32 fca8dc8b...' (SQLite 3.33.0) is statically linked into usr/bin/codesys3

### squashfs-tools @ 4.4  (third-party, executable, confidence high)
- Files: `usr/sbin/unsquashfs`
- Version basis: usr/share/opkg/info/squashfs-tools.control 'Version: 4.4'

### strace @ 5.7  (third-party, executable, confidence high)
- Files: `usr/bin/strace`
- Version basis: usr/share/opkg/info/strace.control 'Version: 5.7'

### strongswan @ 5.9.5  (third-party, executable, confidence high)
- Files: `usr/lib/plugins/libstrongswan-pkcs7.so`, `usr/lib/plugins/libstrongswan-gcm.so`, `usr/lib/plugins/libstrongswan-revocation.so`, `usr/lib/plugins/libstrongswan-updown.so`, `usr/lib/plugins/libstrongswan-random.so`, `usr/lib/plugins/libstrongswan-pkcs8.so`, `usr/lib/plugins/libstrongswan-curl.so`, `usr/lib/plugins/libstrongswan-af-alg.so`, `usr/lib/plugins/libstrongswan-pgp.so`, `usr/bin/pki`, `usr/lib/plugins/libstrongswan-dnskey.so`, `usr/lib/plugins/libstrongswan-fips-prf.so`
- Version basis: usr/share/opkg/info/strongswan.control 'Version: 5.9.5'

### sudo @ 1.9.5p2  (third-party, executable, confidence high)
- Files: `usr/libexec/sudo/system_group.so`, `usr/libexec/sudo/sudo_noexec.so`, `usr/bin/sudo`, `usr/libexec/sudo/group_file.so`, `etc/sudoers`
- Version basis: usr/share/opkg/info/sudo.control 'Version: 1.9.5p2'

### swconfig @ not stated in image  (third-party, executable, confidence high)
- Files: `usr/sbin/swconfig`, `usr/lib/libswconfig.so.0.0.0`, `etc/init.d/featuredetect_switch`
- Version basis: usr/share/opkg/info/swconfig.control 'Version: 0'; opkg 'Version: 0' (OpenWrt swconfig, no release stated)

### sysfsutils @ 2.1.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libsysfs.so.2.0.1`
- Version basis: usr/share/opkg/info/libsysfs.control 'Version: 2.1.0'

### syslog-ng @ 3.34.1  (third-party, executable, confidence high)
- Files: `usr/lib/syslog-ng/libafsocket.so`, `usr/lib/syslog-ng/libsecure-logging.so`, `usr/lib/syslog-ng/libafuser.so`, `usr/lib/syslog-ng/libkvformat.so`, `usr/lib/syslog-ng/libappmodel.so`, `usr/lib/syslog-ng/libbasicfuncs.so`, `usr/lib/syslog-ng/libgraphite.so`, `usr/lib/syslog-ng/libjson-plugin.so`, `usr/lib/syslog-ng/libafprog.so`, `usr/lib/syslog-ng/libtfgetent.so`, `usr/lib/syslog-ng/libcryptofuncs.so`, `usr/lib/syslog-ng/libaffile.so`
- Version basis: usr/share/opkg/info/syslogng.control 'Version: 3.34.1'

### tar @ 1.32  (third-party, executable, confidence high)
- Files: `usr/bin/tar`
- Version basis: usr/share/opkg/info/tar.control 'Version: 1.32'

### tcpdump @ 4.99.1  (third-party, executable, confidence high)
- Files: `usr/sbin/tcpdump`
- Version basis: usr/share/opkg/info/tcpdump.control 'Version: 4.99.1'

### tinyxml @ not stated in image  (third-party, static, confidence medium)
- Files: `usr/bin/qflash/qflash`
- Version basis: 'tinyxml.cpp', 'tinyxmlparser.cpp' and TiXml* class names in usr/bin/qflash/qflash; no release stated

### tzdata @ not stated in image  (third-party, data, confidence high)
- Files: `usr/share/zoneinfo/zoneinfos`, `etc/localtime`, `etc/timezone`, `etc/TZname`, `usr/share/zoneinfo/zoneinfo.tar.bz2`, `etc/TZ`, `usr/share/zoneinfo/allzones`
- Version basis: usr/share/opkg/info/timezone.control 'Version: 1.0'; usr/share/zoneinfo/zoneinfo.tar.bz2 (615 entries, no version file); opkg 'timezone 1.0' is the PTXdist packaging version

### uci @ not stated in image  (third-party, shared-library, confidence high)
- Files: `usr/lib/libuci.so`
- Version basis: usr/share/opkg/info/libuci.control 'Version: gitmaster'; opkg 'Version: gitmaster' (OpenWrt UCI library, git snapshot; no release stated)

### udev @ 182  (third-party, executable, confidence high)
- Files: `usr/lib/udev/udevd`, `usr/bin/udevadm`, `usr/lib/libudev.so.0.13.1`, `usr/lib/udev/rules.d/75-net-description.rules`, `usr/lib/udev/rules.d/60-persistent-storage.rules`, `usr/lib/udev/rules.d/95-udev-late.rules`, `usr/lib/udev/rules.d/60-persistent-input.rules`, `usr/lib/udev/rules.d/78-sound-card.rules`, `usr/lib/udev/rules.d/50-udev-default.rules`, `usr/lib/udev/rules.d/75-tty-description.rules`, `etc/init.d/udev`, `usr/lib/udev/rules.d/60-persistent-alsa.rules`
- Version basis: usr/share/opkg/info/udev.control 'Version: 182'; 'udev-182' in usr/lib/udev/udevd

### unified-automation-ansi-c-sdk @ 1.9.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/libuastack.so`, `usr/bin/opcua-server`
- Version basis: usr/share/opkg/info/opcuacsdk.control 'Version: 1.9.2'; 'Generated with Unified Automation Ansi C SDK using OpenSSL', '1.9.2.463' and build path 'build-target/opcuacsdk-1.9.2/src/uaserver/...' in usr/bin/opcua-server (server SDK statically linked); stack in usr/lib/libuastack.so

### unzip @ 6.0  (third-party, executable, confidence high)
- Files: `usr/bin/unzip`
- Version basis: usr/share/opkg/info/unzip.control 'Version: 6.0'

### usbutils @ 007  (third-party, data, confidence high)
- Files: `usr/share/usb.ids`
- Version basis: usr/share/opkg/info/usbutils.control 'Version: 007'; only usr/share/usb.ids is installed (no lsusb binary)

### util-linux @ 2.36  (third-party, executable, confidence high)
- Files: `usr/bin/mountpoint`, `usr/sbin/swapon`, `usr/bin/ipcs`, `usr/sbin/blkid`, `usr/bin/mount`, `usr/bin/uuidgen`, `usr/lib/libblkid.so.1.1.0`, `usr/sbin/cfdisk`, `usr/lib/libfdisk.so.1.1.0`, `usr/sbin/findfs`, `usr/lib/libsmartcols.so.1.1.0`, `usr/lib/libmount.so.1.1.0`
- Version basis: usr/share/opkg/info/util-linux-ng.control 'Version: 2.36'; 'util-linux 2.36' in usr/bin/chrt and others

### watchdog @ 5.15  (third-party, executable, confidence high)
- Files: `usr/sbin/watchdog`, `etc/watchdog.conf`, `etc/init.d/watchdog`
- Version basis: usr/share/opkg/info/watchdog.control 'Version: 5.15'

### wpa_supplicant @ 2.10  (third-party, executable, confidence high)
- Files: `usr/sbin/wpa_passphrase`, `usr/sbin/wpa_supplicant`, `usr/share/dbus-1/system-services/fi.w1.wpa_supplicant1.service`, `usr/share/dbus-1/system.d/wpa_supplicant.conf`, `etc/wpa_supplicant.conf`
- Version basis: usr/share/opkg/info/wpa-supplicant.control 'Version: 2.10'

### xmlstarlet @ 1.6.1  (third-party, executable, confidence high)
- Files: `usr/bin/xmlstarlet`
- Version basis: usr/share/opkg/info/xmlstarlet.control 'Version: 1.6.1'

### xz @ 5.2.5  (third-party, executable, confidence high)
- Files: `usr/lib/liblzma.so.5.2.5`
- Version basis: usr/share/opkg/info/xz.control 'Version: 5.2.5'

### zip @ 3.0  (third-party, executable, confidence high)
- Files: `usr/bin/zip`
- Version basis: usr/share/opkg/info/zip.control 'Version: 3.0'

### zlib @ 1.2.11  (third-party, shared-library, confidence high)
- Files: `usr/lib/libz.so.1.2.11`
- Version basis: usr/share/opkg/info/zlib.control 'Version: 1.2.11'; 'deflate 1.2.11' in usr/lib/libz.so.1.2.11
