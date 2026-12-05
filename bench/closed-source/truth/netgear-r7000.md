# Ground truth: netgear-r7000

Image: NETGEAR R7000 firmware V1.0.11.136_10.2.120 (`unpack\netgear-r7000\pkg\R7000-V1.0.11.136_10.2.120.chk`)

Broadcom BCM4708 router. CHK header 0x3a bytes, then TRX v1: partition 0 = LZMA kernel (Linux 2.6.36.4brcmarm+), partition 1 = squashfs rootfs. The rootfs carries opt/bit/bitdefender.tar (Bitdefender/NETGEAR Armor agent, 80 ELFs) whose members are listed as `opt/bit/bitdefender.tar!/...`. Static archives usr/lib/libcurl.a and usr/local/lib/liblzo2.a are counted as code objects. Non-code data: usr/sbin/rule.trf (Trend Micro signatures), share/*.tar.* (device/OUI tables).

Components: 88 third-party, 6 vendor.

| # | class | name | version | linkage | confidence |
|---|---|---|---|---|---|
| 1 | third-party | linux | 2.6.36.4 | kernel | high |
| 2 | third-party | busybox | 1.22.1 | program | high |
| 3 | third-party | uclibc | — | shared-lib | high |
| 4 | third-party | gcc | 4.5.3 | shared-lib | high |
| 5 | third-party | openssl | 1.0.2h | shared-lib | high |
| 6 | third-party | zlib | 1.2.5 | shared-lib | high |
| 7 | third-party | curl | 7.36.0 | shared-lib | high |
| 8 | third-party | curl | 7.36.0 | static-embedded | high |
| 9 | third-party | lzo | 2.06 | static-embedded | high |
| 10 | third-party | samba | 4.4.3 | shared-lib | high |
| 11 | third-party | heimdal | — | shared-lib | high |
| 12 | third-party | ldb | 1.1.26 | shared-lib | high |
| 13 | third-party | talloc | — | shared-lib | high |
| 14 | third-party | tdb | — | shared-lib | high |
| 15 | third-party | tevent | — | shared-lib | high |
| 16 | third-party | dnsmasq | — | program | high |
| 17 | third-party | iptables | 1.4.12.2 | program | high |
| 18 | third-party | iproute2 | ss051007 | program | high |
| 19 | third-party | ppp | 2.4.4 | program | high |
| 20 | third-party | pptpd | 1.3.4 | program | high |
| 21 | third-party | pptp | 1.7.0 | program | high |
| 22 | third-party | l2tpd | 0.69 | program | high |
| 23 | third-party | rp-pppoe | 3.5 | program | high |
| 24 | third-party | openvpn | 2.3.1 | program | high |
| 25 | third-party | wget | 1.14 | program | high |
| 26 | third-party | tcpdump | 4.99.1 | program | high |
| 27 | third-party | libpcap | 1.4.0 | static-embedded | high |
| 28 | third-party | hdparm | 9.43 | program | high |
| 29 | third-party | sysstat | 10.1.1 | program | high |
| 30 | third-party | procps | — | program | high |
| 31 | third-party | schedutils | — | program | high |
| 32 | third-party | bridge-utils | 1.0.6 | program | high |
| 33 | third-party | bzip2 | 1.0.6 | program | high |
| 34 | third-party | unzip | — | program | high |
| 35 | third-party | zip | 3.0 | program | medium |
| 36 | third-party | netkit-ftp | 0.18-pre1 | program | high |
| 37 | third-party | bftpd | 1.6.6 | program | high |
| 38 | third-party | radvd | 1.3 | program | high |
| 39 | third-party | wide-dhcpv6 | — | program | high |
| 40 | third-party | zebra | — | program | high |
| 41 | third-party | picocom | 1.4 | program | high |
| 42 | third-party | udhcp | 0.9.8 | program | high |
| 43 | third-party | udhcp | 0.9.8 | static-embedded | high |
| 44 | third-party | hotplug2 | — | program | high |
| 45 | third-party | udev | — | program | high |
| 46 | third-party | utelnetd | — | program | high |
| 47 | third-party | ntpclient | — | program | high |
| 48 | third-party | hd-idle | — | program | high |
| 49 | third-party | lltd | 1.2 | program | high |
| 50 | third-party | ipset | 6.29 | program | high |
| 51 | third-party | libmnl | — | shared-lib | high |
| 52 | third-party | vconfig | — | program | high |
| 53 | third-party | zeroconf | — | program | medium |
| 54 | third-party | broadcom-wl | 7.14.89.26027 | kernel-module | high |
| 55 | third-party | broadcom-hnd | 7.14.89.2602 | kernel-module | high |
| 56 | third-party | trend-micro-dpi | — | kernel-module | high |
| 57 | third-party | zlib | 1.2.8 | static-embedded | high |
| 58 | third-party | ookla-speedtest | 3.7.7.33 | program | high |
| 59 | third-party | curl | 7.68.0-DEV | static-embedded | high |
| 60 | third-party | mbedtls | 2.16.0 | static-embedded | high |
| 61 | third-party | paragon-ufsd | lke_9.5.1_b270 | kernel-module | high |
| 62 | third-party | paragon-ufsd | 7.39 | program | high |
| 63 | third-party | kcodes-netusb | 1.12.16 | kernel-module | medium |
| 64 | third-party | longcheer-lctserial | 0.03 | kernel-module | high |
| 65 | third-party | circle-agent | 1.2.2 | program | medium |
| 66 | third-party | gsoap | 2.7 | static-embedded | high |
| 67 | third-party | boost | — | static-embedded | high |
| 68 | third-party | cjson | — | static-embedded | high |
| 69 | third-party | bitdefender-box | 2.1.65-2~61f979c75 | program | high |
| 70 | third-party | bitdefender-guster | 0.13.5335 | program | high |
| 71 | third-party | bitdefender-sav | 1.0.1.396 | shared-lib | high |
| 72 | third-party | bitdefender-va | 1.0.0.15 | program | high |
| 73 | third-party | bitdefender-bdbroker-client | — | shared-lib | high |
| 74 | third-party | uclibc-ng | 1.0.22 | shared-lib | high |
| 75 | third-party | gcc | — | shared-lib | high |
| 76 | third-party | openssl | 1.0.2r | shared-lib | high |
| 77 | third-party | curl | 7.61.1 | shared-lib | high |
| 78 | third-party | zlib | 1.2.8 | shared-lib | high |
| 79 | third-party | zlib | 1.2.11 | static-embedded | high |
| 80 | third-party | libssh2 | 1.6.0 | shared-lib | high |
| 81 | third-party | jemalloc | 5.0.1 | shared-lib | high |
| 82 | third-party | mbedtls | 2.13.0 | shared-lib | high |
| 83 | third-party | jansson | — | shared-lib | high |
| 84 | third-party | libupnp | 1.8.4 | shared-lib | high |
| 85 | third-party | avahi | — | shared-lib | high |
| 86 | third-party | uci | — | shared-lib | high |
| 87 | third-party | libubox | — | shared-lib | high |
| 88 | third-party | breakpad | — | shared-lib | high |
| 89 | vendor | netgear acos kernel modules | — | kernel-module | high |
| 90 | vendor | netgear readycloud (rcagent) | — | program | high |
| 91 | vendor | netgear readyshare remote (leafp2p, remote) | — | program | high |
| 92 | vendor | netgear xagent / genie | — | program | high |
| 93 | vendor | netgear armor integration (upAgent, bdbroker clients) | — | program | high |
| 94 | vendor | netgear acos core (rc, httpd, upnpd, libacos_shared, libnvram, libshared ...) | — | program | high |

## 1. linux 2.6.36.4 (third-party, kernel, confidence high)

- files: `R7000-V1.0.11.136_10.2.120.chk!/trx-partition0 (LZMA kernel)`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/connector/cn.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/i2c/algos/i2c-algo-bit.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/i2c/busses/i2c-bcm5301x.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/scsi/scsi_wait_scan.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/usb/host/ehci-hcd.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/usb/host/ohci-hcd.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/usb/host/xhci-hcd.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/lib/libcrc32c.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/net/sched/sch_hfsc.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/net/sched/sch_tbf.ko`
- version basis: "Linux version 2.6.36.4brcmarm+ (benchu@186server) (gcc version 4.5.3 (Buildroot 2012.02) ) #30 SMP PREEMPT Fri May 20 09:48:03 CST 2022" in LZMA-decompressed TRX partition 0; module vermagic=2.6.36.4brcmarm+
- notes: Kernel is the LZMA stream at TRX (offset 0x3a in .chk) partition 0. In-tree modules (cn, i2c-algo-bit, i2c-bcm5301x, scsi_wait_scan, ehci/ohci/xhci-hcd, libcrc32c, sch_hfsc, sch_tbf) carry vermagic 2.6.36.4brcmarm+.

## 2. busybox 1.22.1 (third-party, program, confidence high)

- files: `bin/busybox`
- version basis: "BusyBox v1.22.1 (2022-05-20 10:49:03 CST)" in bin/busybox

## 3. uclibc (third-party, shared-lib, confidence high)

- files: `lib/ld-uClibc.so.0`, `lib/libc.so.0`, `lib/libcrypt.so.0`, `lib/libdl.so.0`, `lib/libm.so.0`, `lib/libnsl.so.0`, `lib/libpthread.so.0`, `lib/libresolv.so.0`, `lib/libutil.so.0`, `usr/lib/librt.so`, `usr/lib/librt.so.0`
- version basis: not stated in image
- notes: uClibc 0.9.x-style sonames (ld-uClibc.so.0, libc.so.0, "__uClibc_main"); no version string in the libraries.

## 4. gcc 4.5.3 (third-party, shared-lib, confidence high)

- files: `lib/libgcc_s.so.1`, `usr/lib/libstdc++.so.6`
- version basis: "GCC: (Buildroot 2012.02) 4.5.3" in lib/libgcc_s.so.1 and usr/lib/libstdc++.so.6 (+ buildroot gcc-4.5.3 build paths)
- notes: GCC runtime libraries (libgcc_s, libstdc++) of the Broadcom hndtools gcc 4.5.3 toolchain.

## 5. openssl 1.0.2h (third-party, shared-lib, confidence high)

- files: `lib/libcrypto.so.1.0.0`, `lib/libssl.so.1.0.0`, `usr/share/libcrypto.so.1.0.0`, `usr/share/libssl.so.1.0.0`, `usr/local/sbin/openssl`
- version basis: "OpenSSL 1.0.2h  3 May 2016" in lib/libssl.so.1.0.0, lib/libcrypto.so.1.0.0 ("... part of OpenSSL 1.0.2h"), the identical copies in usr/share/, and usr/local/sbin/openssl
- notes: /usr/share/lib{ssl,crypto}.so.1.0.0 are byte-size-identical copies of the /lib ones (same banner).

## 6. zlib 1.2.5 (third-party, shared-lib, confidence high)

- files: `usr/lib/libz.so.1`
- version basis: " deflate 1.2.5 Copyright 1995-2010" / " inflate 1.2.5" in usr/lib/libz.so.1

## 7. curl 7.36.0 (third-party, shared-lib, confidence high)

- files: `usr/lib/libcurl.so`, `usr/lib/libcurl.so.4.3.0`, `usr/lib/libcurl.a`, `sbin/curl`
- version basis: "libcurl/7.36.0" in usr/lib/libcurl.so.4.3.0 (and copy usr/lib/libcurl.so, static archive usr/lib/libcurl.a); "curl 7.36.0 (arm-unknown-linux-gnu)" in sbin/curl
- notes: usr/lib/libcurl.a is a static ar archive (libcurl_la-*.o objects) shipped in the image.

## 8. curl 7.36.0 (third-party, static-embedded, confidence high)

- files: `bin/upAgent`
- version basis: "curl 7.36.0" string in bin/upAgent; curl_easy_init defined (HIDDEN) in its symtab; no libcurl NEEDED
- notes: Statically linked libcurl inside NETGEAR upAgent.

## 9. lzo 2.06 (third-party, static-embedded, confidence high)

- files: `usr/local/lib/liblzo2.a`
- version basis: "2.06" version string in usr/local/lib/liblzo2.a (lzo1*.o members)
- notes: Static library archive shipped in the image (build leftover; OpenVPN is built with LZO but is stripped, so the copy inside openvpn cannot be confirmed).

## 10. samba 4.4.3 (third-party, shared-lib, confidence high)

- files: `lib/libCHARSET3-samba4.so`, `lib/libaddns-samba4.so`, `lib/libads-samba4.so`, `lib/libasn1util-samba4.so`, `lib/libauth-sam-reply-samba4.so`, `lib/libauth-samba4.so`, `lib/libauthkrb5-samba4.so`, `lib/libcli-cldap-samba4.so`, `lib/libcli-ldap-common-samba4.so`, `lib/libcli-nbt-samba4.so`, `lib/libcli-smb-common-samba4.so`, `lib/libcli-spoolss-samba4.so`, `lib/libcliauth-samba4.so`, `lib/libdbwrap-samba4.so`, `lib/libdcerpc-binding.so.0`, `lib/libdcerpc-samba-samba4.so`, `lib/libflag-mapping-samba4.so`, `lib/libgenrand-samba4.so`, `lib/libgensec-samba4.so`, `lib/libgse-samba4.so`, `lib/libinterfaces-samba4.so`, `lib/libiov-buf-samba4.so`, `lib/libkrb5-samba4.so.26`, `lib/libkrb5samba-samba4.so`, `lib/libldbsamba-samba4.so`, `lib/liblibcli-lsa3-samba4.so`, `lib/liblibcli-netlogon3-samba4.so`, `lib/liblibsmb-samba4.so`, `lib/libmessages-dgm-samba4.so`, `lib/libmessages-util-samba4.so`, `lib/libmsghdr-samba4.so`, `lib/libmsrpc3-samba4.so`, `lib/libndr-krb5pac.so.0`, `lib/libndr-nbt.so.0`, `lib/libndr-samba-samba4.so`, `lib/libndr-samba4.so`, `lib/libndr-standard.so.0`, `lib/libndr.so.0`, `lib/libnetapi.so.0`, `lib/libnpa-tstream-samba4.so`, `lib/libpopt-samba3-samba4.so`, `lib/libpopt-samba4.so`, `lib/libprinting-migrate-samba4.so`, `lib/libreplace-samba4.so`, `lib/libsamba-cluster-support-samba4.so`, `lib/libsamba-credentials.so.0`, `lib/libsamba-debug-samba4.so`, `lib/libsamba-errors.so.1`, `lib/libsamba-hostconfig.so.0`, `lib/libsamba-modules-samba4.so`, `lib/libsamba-passdb.so.0`, `lib/libsamba-security-samba4.so`, `lib/libsamba-sockets-samba4.so`, `lib/libsamba-util.so.0`, `lib/libsamba3-util-samba4.so`, `lib/libsamdb-common-samba4.so`, `lib/libsamdb.so.0`, `lib/libsecrets3-samba4.so`, `lib/libserver-id-db-samba4.so`, `lib/libserver-role-samba4.so`, `lib/libsmb-transport-samba4.so`, `lib/libsmbconf.so.0`, `lib/libsmbd-base-samba4.so`, `lib/libsmbd-conn-samba4.so`, `lib/libsmbd-shim-samba4.so`, `lib/libsmbregistry-samba4.so`, `lib/libsocket-blocking-samba4.so`, `lib/libsys-rw-samba4.so`, `lib/libtalloc-report-samba4.so`, `lib/libtdb-wrap-samba4.so`, `lib/libtime-basic-samba4.so`, `lib/libutil-cmdline-samba4.so`, `lib/libutil-reg-samba4.so`, `lib/libutil-setid-samba4.so`, `lib/libutil-tdb-samba4.so`, `lib/libwbclient.so.0`, `lib/libwinbind-client-samba4.so`, `lib/libtevent-util.so.0`, `lib/libtevent-unix-util.so.0`, `usr/local/samba/nmbd`, `usr/local/samba/pdbedit`, `usr/local/samba/smbd`
- version basis: "4.4.3" version string in lib/libsamba-hostconfig.so.0 (SAMBA_VERSION_STRING); Samba 4 *-samba4.so library set
- notes: Samba 4 file server (smbd/nmbd/pdbedit in /usr/local/samba) and its private libraries in /lib.

## 11. heimdal (third-party, shared-lib, confidence high)

- files: `lib/libasn1-samba4.so.8`, `lib/libcom_err-samba4.so.0`, `lib/libgssapi-samba4.so.2`, `lib/libhcrypto-samba4.so.5`, `lib/libheimbase-samba4.so.1`, `lib/libhx509-samba4.so.5`, `lib/libroken-samba4.so.19`, `lib/libwind-samba4.so.0`
- version basis: not stated in image
- notes: Samba-bundled Heimdal Kerberos libraries (libasn1/libgssapi/libhcrypto/libheimbase/libhx509/libkrb5/libroken/libwind/libcom_err -samba4); no Heimdal version string.

## 12. ldb 1.1.26 (third-party, shared-lib, confidence high)

- files: `lib/libldb.so.1`
- version basis: "1.1.26" version string in lib/libldb.so.1

## 13. talloc (third-party, shared-lib, confidence high)

- files: `lib/libtalloc.so.2`
- version basis: not stated in image

## 14. tdb (third-party, shared-lib, confidence high)

- files: `lib/libtdb.so.1`
- version basis: not stated in image

## 15. tevent (third-party, shared-lib, confidence high)

- files: `lib/libtevent.so.0`
- version basis: not stated in image
- notes: libtevent-util.so.0 / libtevent-unix-util.so.0 are Samba-internal helpers (counted under samba).

## 16. dnsmasq (third-party, program, confidence high)

- files: `usr/sbin/dnsmasq`
- version basis: not stated in image
- notes: "Dnsmasq version %s", "Copyright (c) 2000-2021 Simon Kelley"; the version string itself is not present in the binary.

## 17. iptables 1.4.12.2 (third-party, program, confidence high)

- files: `usr/lib/libip4tc.so`, `usr/lib/libip4tc.so.0.0.0`, `usr/lib/libip6tc.so`, `usr/lib/libip6tc.so.0.0.0`, `usr/lib/libiptc.so`, `usr/lib/libiptc.so.0.0.0`, `usr/lib/libxtables.so`, `usr/lib/libxtables.so.7.0.0`, `usr/sbin/xtables-multi`, `usr/sbin/sbin/xtables-multi`, `usr/sbin/ip6tables`, `usr/sbin/ip6tables-restore`, `usr/sbin/ip6tables-save`, `usr/lib/xtables/libip6t_HL.so`, `usr/lib/xtables/libip6t_LOG.so`, `usr/lib/xtables/libip6t_REJECT.so`, `usr/lib/xtables/libip6t_ah.so`, `usr/lib/xtables/libip6t_dst.so`, `usr/lib/xtables/libip6t_eui64.so`, `usr/lib/xtables/libip6t_frag.so`, `usr/lib/xtables/libip6t_hbh.so`, `usr/lib/xtables/libip6t_hl.so`, `usr/lib/xtables/libip6t_icmp6.so`, `usr/lib/xtables/libip6t_ipv6header.so`, `usr/lib/xtables/libip6t_mh.so`, `usr/lib/xtables/libip6t_rt.so`, `usr/lib/xtables/libipt_CLUSTERIP.so`, `usr/lib/xtables/libipt_DNAT.so`, `usr/lib/xtables/libipt_ECN.so`, `usr/lib/xtables/libipt_LOG.so`, `usr/lib/xtables/libipt_MASQUERADE.so`, `usr/lib/xtables/libipt_MIRROR.so`, `usr/lib/xtables/libipt_NETMAP.so`, `usr/lib/xtables/libipt_REDIRECT.so`, `usr/lib/xtables/libipt_REJECT.so`, `usr/lib/xtables/libipt_SAME.so`, `usr/lib/xtables/libipt_SNAT.so`, `usr/lib/xtables/libipt_TTL.so`, `usr/lib/xtables/libipt_ULOG.so`, `usr/lib/xtables/libipt_addrtype.so`, `usr/lib/xtables/libipt_ah.so`, `usr/lib/xtables/libipt_ecn.so`, `usr/lib/xtables/libipt_icmp.so`, `usr/lib/xtables/libipt_realm.so`, `usr/lib/xtables/libipt_ttl.so`, `usr/lib/xtables/libipt_unclean.so`, `usr/lib/xtables/libxt_AUDIT.so`, `usr/lib/xtables/libxt_CHECKSUM.so`, `usr/lib/xtables/libxt_CLASSIFY.so`, `usr/lib/xtables/libxt_CONNMARK.so`, `usr/lib/xtables/libxt_CONNSECMARK.so`, `usr/lib/xtables/libxt_CT.so`, `usr/lib/xtables/libxt_DSCP.so`, `usr/lib/xtables/libxt_IDLETIMER.so`, `usr/lib/xtables/libxt_LED.so`, `usr/lib/xtables/libxt_MARK.so`, `usr/lib/xtables/libxt_NFLOG.so`, `usr/lib/xtables/libxt_NFQUEUE.so`, `usr/lib/xtables/libxt_NOTRACK.so`, `usr/lib/xtables/libxt_RATEEST.so`, `usr/lib/xtables/libxt_SECMARK.so`, `usr/lib/xtables/libxt_SET.so`, `usr/lib/xtables/libxt_TCPMSS.so`, `usr/lib/xtables/libxt_TCPOPTSTRIP.so`, `usr/lib/xtables/libxt_TEE.so`, `usr/lib/xtables/libxt_TOS.so`, `usr/lib/xtables/libxt_TPROXY.so`, `usr/lib/xtables/libxt_TRACE.so`, `usr/lib/xtables/libxt_cluster.so`, `usr/lib/xtables/libxt_comment.so`, `usr/lib/xtables/libxt_connbytes.so`, `usr/lib/xtables/libxt_connlimit.so`, `usr/lib/xtables/libxt_connmark.so`, `usr/lib/xtables/libxt_conntrack.so`, `usr/lib/xtables/libxt_cpu.so`, `usr/lib/xtables/libxt_ctf_flags.so`, `usr/lib/xtables/libxt_dccp.so`, `usr/lib/xtables/libxt_devgroup.so`, `usr/lib/xtables/libxt_dscp.so`, `usr/lib/xtables/libxt_esp.so`, `usr/lib/xtables/libxt_hashlimit.so`, `usr/lib/xtables/libxt_helper.so`, `usr/lib/xtables/libxt_iprange.so`, `usr/lib/xtables/libxt_ipvs.so`, `usr/lib/xtables/libxt_length.so`, `usr/lib/xtables/libxt_limit.so`, `usr/lib/xtables/libxt_mac.so`, `usr/lib/xtables/libxt_mark.so`, `usr/lib/xtables/libxt_multiport.so`, `usr/lib/xtables/libxt_osf.so`, `usr/lib/xtables/libxt_owner.so`, `usr/lib/xtables/libxt_physdev.so`, `usr/lib/xtables/libxt_pkttype.so`, `usr/lib/xtables/libxt_policy.so`, `usr/lib/xtables/libxt_quota.so`, `usr/lib/xtables/libxt_rateest.so`, `usr/lib/xtables/libxt_recent.so`, `usr/lib/xtables/libxt_sctp.so`, `usr/lib/xtables/libxt_set.so`, `usr/lib/xtables/libxt_socket.so`, `usr/lib/xtables/libxt_standard.so`, `usr/lib/xtables/libxt_state.so`, `usr/lib/xtables/libxt_statistic.so`, `usr/lib/xtables/libxt_string.so`, `usr/lib/xtables/libxt_tcp.so`, `usr/lib/xtables/libxt_tcpmss.so`, `usr/lib/xtables/libxt_time.so`, `usr/lib/xtables/libxt_tos.so`, `usr/lib/xtables/libxt_u32.so`, `usr/lib/xtables/libxt_udp.so`
- version basis: "1.4.12.2" version string next to "# Generated by iptables-save v%s" in usr/sbin/xtables-multi, usr/sbin/sbin/xtables-multi and usr/sbin/ip6tables
- notes: Two builds: usr/sbin/xtables-multi + ip6tables* from the Broadcom SDK tree (AARDVARK_REL_6_30_163_13 path), usr/sbin/sbin/xtables-multi + libs from NETGEAR iptables-1.4.12 tree; both report 1.4.12.2. 97 xtables extension plugins.

## 18. iproute2 ss051007 (third-party, program, confidence high)

- files: `usr/sbin/ip`, `usr/sbin/tc`, `usr/lib/tc/q_netem.so`
- version basis: "ip utility, iproute2-ss%s" + "051007" in usr/sbin/ip (same "051007" in usr/sbin/tc)

## 19. ppp 2.4.4 (third-party, program, confidence high)

- files: `sbin/pppd`, `usr/sbin/chat`
- version basis: "2.4.4" next to "pppd version %s" and "@DESTDIR@/lib/pppd/2.4.4" in sbin/pppd
- notes: chat (usr/sbin/chat) is the ppp distribution chat program; it carries no version string.

## 20. pptpd 1.3.4 (third-party, program, confidence high)

- files: `sbin/pptpd`, `sbin/pptpctrl`, `sbin/bcrelay`, `lib/pptpd/pptpd-logwtmp.so`
- version basis: "pptpd v%s" + "1.3.4" in sbin/pptpd; build path ".../ap/gpl/pptpd/pptpd-1.3.4/plugins" in lib/pptpd/pptpd-logwtmp.so

## 21. pptp 1.7.0 (third-party, program, confidence high)

- files: `usr/sbin/pptp`
- version basis: "pptp version 1.7.0" in usr/sbin/pptp
- notes: PPTP-linux client.

## 22. l2tpd 0.69 (third-party, program, confidence high)

- files: `usr/sbin/l2tpd`
- version basis: "l2tpd version 0.69 started on %s PID:%d" in usr/sbin/l2tpd

## 23. rp-pppoe 3.5 (third-party, program, confidence high)

- files: `usr/sbin/IPv6-relay`
- version basis: "PPPoE Version %s, Copyright (C) 2001 Roaring Penguin Software Inc." + "3.5" in usr/sbin/IPv6-relay
- notes: IPv6-relay is rp-pppoe pppoe-relay (usage text "-n nsess -- Maxmimum number of sessions to relay", "relayLoop").

## 24. openvpn 2.3.1 (third-party, program, confidence high)

- files: `usr/local/sbin/openvpn`, `usr/local/lib/openvpn/plugins/openvpn-plugin-down-root.so`
- version basis: "OpenVPN 2.3.1 arm-unknown-linux-gnu [SSL (OpenSSL)] [LZO] [EPOLL] [eurephia] [MH] [IPv6] built on May 20 2022" in usr/local/sbin/openvpn

## 25. wget 1.14 (third-party, program, confidence high)

- files: `bin/wget`
- version basis: "1.14" + "GNU Wget %s built on %s." in bin/wget

## 26. tcpdump 4.99.1 (third-party, program, confidence high)

- files: `usr/bin/tcpdump`
- version basis: "%s version 4.99.1" in usr/bin/tcpdump

## 27. libpcap 1.4.0 (third-party, static-embedded, confidence high)

- files: `usr/bin/tcpdump`
- version basis: "libpcap version 1.4.0" in usr/bin/tcpdump (no libpcap.so in image; tcpdump NEEDED only libcrypto/libgcc_s/libc)

## 28. hdparm 9.43 (third-party, program, confidence high)

- files: `sbin/hdparm`
- version basis: "get/set hard disk parameters - version v9.43, by Mark Lord." in sbin/hdparm

## 29. sysstat 10.1.1 (third-party, program, confidence high)

- files: `usr/bin/mpstat`
- version basis: "@(#)sysstat-10.1.1: mpstat.c compiled May 20 2022" in usr/bin/mpstat

## 30. procps (third-party, program, confidence high)

- files: `usr/bin/vmstat`
- version basis: not stated in image
- notes: procps vmstat ("usage: vmstat [-V] [-n] [delay [count]]", "slabinfo - version:"); no version string.

## 31. schedutils (third-party, program, confidence high)

- files: `usr/bin/taskset`
- version basis: not stated in image
- notes: "taskset version VERSION" literal (schedutils taskset by Robert Love); no real version.

## 32. bridge-utils 1.0.6 (third-party, program, confidence high)

- files: `usr/sbin/brctl`
- version basis: "bridge-utils" + "1.0.6" in usr/sbin/brctl

## 33. bzip2 1.0.6 (third-party, program, confidence high)

- files: `usr/sbin/bzip2`
- version basis: "1.0.6, 6-Sept-2010" in usr/sbin/bzip2

## 34. unzip (third-party, program, confidence high)

- files: `usr/sbin/unzip`, `usr/sbin/unzipsfx`, `usr/sbin/zipinfo`, `usr/sbin/funzip`
- version basis: not stated in image
- external version (not from image): 6.0 (20 April 2009 release date)
- notes: Info-ZIP UnZip ("UnZip %d.%d%d%s of %s, by Info-ZIP", date "20 April 2009"); the numeric version is assembled from integers, not stated as a string. funzip states its own "3.95 of 20 January 2009".

## 35. zip 3.0 (third-party, program, confidence medium)

- files: `usr/sbin/zip`, `usr/sbin/zipcloak`, `usr/sbin/zipnote`, `usr/sbin/zipsplit`
- version basis: bare "3.0" string in usr/sbin/zip together with "(modified for Zip 3)" / "See the manual page for Zip 3.0"
- notes: Info-ZIP Zip. Medium: the version is a bare "3.0" string, not a full banner.

## 36. netkit-ftp 0.18-pre1 (third-party, program, confidence high)

- files: `usr/sbin/ftp`
- version basis: "$NetKit: netkit-ftp-0.18-pre1 $" in usr/sbin/ftp

## 37. bftpd 1.6.6 (third-party, program, confidence high)

- files: `usr/sbin/bftpd`
- version basis: "1.6.6" version string in usr/sbin/bftpd

## 38. radvd 1.3 (third-party, program, confidence high)

- files: `usr/sbin/radvd`
- version basis: "Version: %s" followed by "1.3" in usr/sbin/radvd

## 39. wide-dhcpv6 (third-party, program, confidence high)

- files: `usr/sbin/dhcp6c`, `usr/sbin/dhcp6s`
- version basis: not stated in image
- notes: WIDE-DHCPv6 client/server (dhcp6_timer_rest, "usage: dhcp6s [-c configfile] [-dDf] [interface]"); no version string.

## 40. zebra (third-party, program, confidence high)

- files: `usr/sbin/zebra`, `usr/sbin/ripd`
- version basis: not stated in image
- notes: GNU Zebra routing daemons ("bug-zebra@gnu.org", "IP zebra access-list"); no Quagga banner and no version string.

## 41. picocom 1.4 (third-party, program, confidence high)

- files: `usr/sbin/picocom`
- version basis: "picocom v%s" + "1.4" in usr/sbin/picocom

## 42. udhcp 0.9.8 (third-party, program, confidence high)

- files: `usr/sbin/udhcpd`
- version basis: "udhcp 0.9.8" in usr/sbin/udhcpd

## 43. udhcp 0.9.8 (third-party, static-embedded, confidence high)

- files: `usr/sbin/wandetect`, `usr/sbin/arp_check`
- version basis: "udhcp 0.9.8" banner in usr/sbin/wandetect and usr/sbin/arp_check
- notes: udhcp client code compiled into NETGEAR WAN-detection tools.

## 44. hotplug2 (third-party, program, confidence high)

- files: `sbin/hotplug2`
- version basis: not stated in image
- notes: "/etc/hotplug2.rules", "--set-coldplug-cmd"; no version string.

## 45. udev (third-party, program, confidence high)

- files: `sbin/udevtrigger`, `lib/udev/vol_id`, `lib/libvolume_id.so.0.78.0`
- version basis: not stated in image
- notes: udev udevtrigger and volume_id (vol_id, libvolume_id.so.0.78.0 - libtool numbering, not a udev release).

## 46. utelnetd (third-party, program, confidence high)

- files: `bin/utelnetd`
- version basis: not stated in image
- notes: "Usage: telnetd [-p port] [-i interface] [-l loginprogram] [-d]" (utelnetd); no version string.

## 47. ntpclient (third-party, program, confidence high)

- files: `sbin/ntpclient`, `usr/sbin/ntpclient`
- version basis: not stated in image
- notes: "Usage: %s [-c count] [-d] -h hostname [-i interval] [-l]" (Larry Doolittle ntpclient) in both copies; no version string.

## 48. hd-idle (third-party, program, confidence high)

- files: `sbin/hd-idle`
- version basis: not stated in image
- notes: "usage: hd-idle [-t <disk>] [-a <name>] [-i <idle_time>] ...", hd-idle.c; no version string.

## 49. lltd 1.2 (third-party, program, confidence high)

- files: `usr/sbin/lld2d`, `usr/sbin/lld2test`
- version basis: "RELEASE 1.2" in usr/sbin/lld2d and usr/sbin/lld2test
- notes: Microsoft Link Layer Topology Discovery responder (lld2d) reference implementation.

## 50. ipset 6.29 (third-party, program, confidence high)

- files: `bin/ipset`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_bitmap_ip.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_bitmap_ipmac.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_bitmap_port.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_ip.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_ipmac.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_ipmark.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_ipport.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_ipportip.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_ipportnet.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_mac.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_net.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_netiface.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_netnet.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_netport.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_hash_netportnet.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/ip_set_list_set.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/xt_set.ko`
- version basis: "6.29" version string in bin/ipset; build paths "/home/tzhang/circle/ipset-6.29/..."
- notes: Userland ipset plus its out-of-tree kernel modules (ip_set*.ko, xt_set.ko; author=Jozsef Kadlecsik) built with the Circle agent.

## 51. libmnl (third-party, shared-lib, confidence high)

- files: `lib/libmnl.so.0.2.0`, `opt/bit/bitdefender.tar!/bitdefender/lib/libmnl.so.0`
- version basis: not stated in image
- external version (not from image): 1.0.3 (ipset build path only)
- notes: LIBMNL_1.x symbol versions; .so.0.2.0 is libtool numbering. ipset build paths mention libmnl-1.0.3 (rpath-like, not used as version).

## 52. vconfig (third-party, program, confidence high)

- files: `usr/sbin/vconfig`
- version basis: not stated in image
- notes: 802.1q VLAN config utility (usage "set_egress_map [vlan-name] [skb_priority] [vlan_qos]", "PER_KERNEL"); no version string.

## 53. zeroconf (third-party, program, confidence medium)

- files: `usr/sbin/zeroconf`
- version basis: not stated in image
- notes: Usage "zeroconf [-f|--force] [-v|--verbose] [-n|--no-fork] [-i|--interface] <interface>" matches the Anand Kumria zeroconf (IPv4LL) daemon. Medium: identification by usage text only.

## 54. broadcom-wl 7.14.89.26027 (third-party, kernel-module, confidence high)

- files: `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/wl/wl.ko`
- version basis: "Broadcom BCM%04x 802.11 Wireless Controller 7.14.89.26027 (r628861) 12fb1a0" in wl.ko

## 55. broadcom-hnd 7.14.89.2602 (third-party, kernel-module, confidence high)

- files: `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/et/et.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ctf/ctf.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/emf/emf.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/igs/igs.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/dpsta/dpsta.ko`, `bin/eapd`, `bin/wps_monitor`, `usr/sbin/nas`, `usr/sbin/acsd`, `usr/sbin/acs_cli`, `usr/sbin/wl`, `usr/sbin/wlconf`, `usr/sbin/et`, `usr/sbin/emf`, `usr/sbin/igs`, `usr/sbin/gbsd`, `usr/sbin/bcmiqosd`, `usr/sbin/iqos_cli`, `usr/sbin/ses`, `usr/sbin/ses_cl`, `usr/lib/libbcm.so`, `usr/lib/libbcmcrypto.so`, `usr/lib/libupnp.so`, `usr/lib/libnetconf.so`
- version basis: "7.14.89.2602 (r534851)" + "Broadcom BCM47XX 10/100/1000 Mbps Ethernet Controller" in et.ko
- notes: Broadcom HND router SDK: proprietary kernel modules (et, ctf, emf, igs, dpsta; license=Proprietary) and userland (nas, eapd, wps_monitor, acsd, wl, wlconf, gbsd, iQoS bcmiqosd/iqos_cli "broadstream_iqos", ses, libbcm, libbcmcrypto, libupnp "UPnP Stack", libnetconf). Version strings differ per piece: nas carries "7.14.89.26027 (r628861)", libbcmcrypto build path BISON04T_REL_7_14_89_2602, ses/ses_cl build path AARDVARK_REL_6_30_163_13.

## 56. trend-micro-dpi (third-party, kernel-module, confidence high)

- files: `lib/modules/tdts.ko`, `lib/modules/tdts_udb.ko`, `lib/modules/tdts_udbfw.ko`, `usr/sbin/tdts_rule_agent`, `usr/sbin/sample.bin`
- version basis: not stated in image
- notes: Trend Micro TDTS DPI engine (tdts.ko "Engine version: %u.%u.%u", license=Proprietary; tdts_udb/tdts_udbfw "UDB version: %d.%d.%d"), rule agent, and the "Sample.bin %d.%d.%d - for testing" ioctl tool; versions are format strings only. usr/sbin/rule.trf is the signature data file (not code).

## 57. zlib 1.2.8 (third-party, static-embedded, confidence high)

- files: `lib/modules/tdts.ko`
- version basis: " inflate 1.2.8 Copyright 1995-2013 Mark Adler" in lib/modules/tdts.ko

## 58. ookla-speedtest 3.7.7.33 (third-party, program, confidence high)

- files: `usr/sbin/ookla`
- version basis: "3.7.7.33" next to "nano", " (netgear-R7000)", "ookla-nano/" in usr/sbin/ookla
- notes: Speedtest by Ookla (nano CLI); statically embeds libcurl 7.68.0-DEV and mbed TLS 2.16.0.

## 59. curl 7.68.0-DEV (third-party, static-embedded, confidence high)

- files: `usr/sbin/ookla`, `opt/bit/bitdefender.tar!/bitdefender/guster/gusterupd`
- version basis: "libcurl/7.68.0-DEV" in usr/sbin/ookla and in bitdefender guster/gusterupd

## 60. mbedtls 2.16.0 (third-party, static-embedded, confidence high)

- files: `usr/sbin/ookla`
- version basis: "mbed TLS 2.16.0" in usr/sbin/ookla

## 61. paragon-ufsd lke_9.5.1_b270 (third-party, kernel-module, confidence high)

- files: `lib/modules/2.6.36.4brcmarm+/kernel/drivers/ufsd/ufsd.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/ufsd/jnl.ko`
- version basis: "Build_for__Netgear_R7000_2.6.36_2016-02-09_lke_9.5.1_b270" / "UFSD_HEAD lke_9.5.1_b270" in ufsd.ko
- notes: Paragon UFSD NTFS/HFS+ driver (description=Paragon ufsd driver, license=Commercial product) and its journal module jnl.ko (description=Paragon jnl driver).

## 62. paragon-ufsd 7.39 (third-party, program, confidence high)

- files: `bin/chkntfs`
- version basis: "UFSD version 7.39 (Apr 22 2013, 12:35:31)" in bin/chkntfs
- notes: Paragon chkntfs utility ("Paragon Software Group") with its own UFSD library build.

## 63. kcodes-netusb 1.12.16 (third-party, kernel-module, confidence medium)

- files: `lib/modules/2.6.36.4brcmarm+/kernel/drivers/usbprinter/NetUSB.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/usbprinter/GPL_NetUSB.ko`, `usr/bin/KC_BONJOUR`, `usr/bin/KC_PRINT`
- version basis: "1.12.16" immediately after the " NetUSB %s, 2009, %08X " banner format in NetUSB.ko
- notes: KCodes NetUSB (author=KCodes, "NetUSB module for Linux 2.6 from KCodes") with KC_PRINT (IPP/RawTCP print server) and KC_BONJOUR. Medium: version inferred from the string adjacent to the "%s" banner format, not a single literal banner.

## 64. longcheer-lctserial 0.03 (third-party, kernel-module, confidence high)

- files: `lib/modules/lctserial.ko`
- version basis: modinfo "version=v0.03" in lib/modules/lctserial.ko
- notes: description=Longcheer usb modem driver, license=GPL (out-of-tree vendor modem driver).

## 65. circle-agent 1.2.2 (third-party, program, confidence medium)

- files: `bin/circled`, `lib/modules/2.6.36.4brcmarm+/kernel/drivers/net/ipset/skipctf.ko`
- version basis: "1.2.2" next to "version=%s, status=circle_running" in bin/circled
- notes: Circle parental-control loader circled (downloads the Circle agent at runtime) and skipctf.ko (license=Circle). Medium: version is a bare string adjacent to the version format string.

## 66. gsoap 2.7 (third-party, static-embedded, confidence high)

- files: `opt/leafp2p/leafp2p`
- version basis: "gSOAP/2.7" in opt/leafp2p/leafp2p

## 67. boost (third-party, static-embedded, confidence high)

- files: `usr/lib/rclibrary.so`, `usr/lib/libreadycloud.so`
- version basis: not stated in image
- notes: Boost.Log compiled code (boost::log::v2s_mt_posix exception/type symbols) inside the ReadyCloud libraries; no Boost version stated.

## 68. cjson (third-party, static-embedded, confidence high)

- files: `bin/upAgent`, `usr/lib/libacos_shared.so`, `usr/sbin/dev_id_api`, `usr/sbin/trafficUsageDetailsD`
- version basis: not stated in image
- notes: cJSON_Parse/cJSON_Delete defined (not imported) in these binaries ("cJSON.c", "cJSON_Invalid (0)"); other NETGEAR binaries import cJSON from libacos_shared.so. No version stated.

## 69. bitdefender-box 2.1.65-2~61f979c75 (third-party, program, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/bin/bdavahi`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdboxsettings`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdbrokerd`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdcloudd`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdcrashd`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdcrypto`, `opt/bit/bitdefender.tar!/bitdefender/bin/bddevicediscovery`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdexchanged`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdgusterd`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdgusterupdd`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdheartbeatd`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdleases-bd`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdleases-ng`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdpush`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdrand`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdsett`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdsetter`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdupnp`, `opt/bit/bitdefender.tar!/bitdefender/bin/bdvad`, `opt/bit/bitdefender.tar!/bitdefender/bin/charon`, `opt/bit/bitdefender.tar!/bitdefender/bin/dump_config`, `opt/bit/bitdefender.tar!/bitdefender/bin/gtables`, `opt/bit/bitdefender.tar!/bitdefender/bin/karma`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbdboxsettingshandlers.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbdbrokerhandler.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbdcloudregisterhandler.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbdcommandshandler.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbdconnectsettingshandler.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbddevmgmthandlers.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbdgusterhandlers.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbdkarmahandlers.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbdpinghandler.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbdpushdeliverylatencyhandler.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbdsubscriptionhandler.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/handlers/libbdvadhandlers.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libbdcloudguardian.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libbddevmgmt.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libbdexchange.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libbdjsonconverter.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libbdkarma.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libbdnc.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libbdparentalmgmt.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libbdpfwmgmt.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libbdutils.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libcommands.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libvalidators.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/plugins/libscheduler.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/plugins/libupdate.so`, `opt/bit/bitdefender.tar`
- version basis: "VERSION=2.1.65-2~61f979c75" in opt/bit/bd_version and bitdefender.tar!/bitdefender/bitdefender-release (BUILT_ON=20200306172201 VENDOR=netgear)
- notes: NETGEAR Armor / Bitdefender BOX agent shipped as a tar archive (21 MB) under /opt/bit; daemons bd*, charon (Bitdefender box-setup, not strongSwan), karma, gtables, libbd* and handler/plugin libraries.

## 70. bitdefender-guster 0.13.5335 (third-party, program, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/guster/guster`, `opt/bit/bitdefender.tar!/bitdefender/guster/gusterupd`, `opt/bit/bitdefender.tar!/bitdefender/guster/gusterupd-helper`, `lib/modules/2.6.36.4brcmarm+/kernel/lib/guster.ko`
- version basis: "0.13.5335" in bitdefender.tar!/bitdefender/guster/guster.version
- notes: Guster traffic-inspection engine; rootfs kernel/lib/guster.ko (license=PROPRIETARY) is its kernel part (version not stated in the .ko).

## 71. bitdefender-sav 1.0.1.396 (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/guster/sav/sav.so`, `opt/bit/bitdefender.tar!/bitdefender/guster/sav/http.so`, `opt/bit/bitdefender.tar!/bitdefender/guster/sav/ssl.so`
- version basis: "1.0.1.396" in bitdefender.tar!/bitdefender/guster/sav/sav.version

## 72. bitdefender-va 1.0.0.15 (third-party, program, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/va/bin/main`, `opt/bit/bitdefender.tar!/bitdefender/va/bin/cveclq.so`
- version basis: "1.0.0.15" in bitdefender.tar!/bitdefender/va/bin/version.txt
- notes: Vulnerability-assessment scanner.

## 73. bitdefender-bdbroker-client (third-party, shared-lib, confidence high)

- files: `lib/libbdbroker.so`
- version basis: not stated in image
- notes: Client library for the Bitdefender bdbrokerd daemon ("bitdefender-box", "bdbrokerd-1.0.skt", "Wrong Protocol Version: Daemon=(%s) vs Client=(%s)"), installed in the rootfs outside the tar; no version.

## 74. uclibc-ng 1.0.22 (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/ld-uClibc-1.0.22.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libuClibc-1.0.22.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libthread_db-1.0.22.so`
- version basis: "1.0.22" / "NPTL 1.0.22" in libuClibc-1.0.22.so (file names ld-uClibc-1.0.22.so etc.)

## 75. gcc (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libgcc_s.so.1`, `opt/bit/bitdefender.tar!/bitdefender/lib/libstdc++.so.6.0.24`, `opt/bit/bitdefender.tar!/bitdefender/lib/libssp.so.0.0.0`
- version basis: not stated in image
- notes: GCC runtime of the Bitdefender OpenWrt/Linaro toolchain (GLIBCXX_3.4.24; Bitdefender binaries carry "GCC: (OpenWrt/Linaro GCC 6.3-2017.02)" / 7.3-2018.05); the libraries do not state their GCC version.

## 76. openssl 1.0.2r (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libcrypto.so.1.0.0`, `opt/bit/bitdefender.tar!/bitdefender/lib/libssl.so.1.0.0`
- version basis: "OpenSSL 1.0.2r  26 Feb 2019" in bitdefender.tar!/bitdefender/lib/libssl.so.1.0.0 and libcrypto.so.1.0.0

## 77. curl 7.61.1 (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libcurl.so.4.5.0`
- version basis: "libcurl/7.61.1" in bitdefender.tar!/bitdefender/lib/libcurl.so.4.5.0

## 78. zlib 1.2.8 (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libz.so.1.2.8`
- version basis: "deflate 1.2.8 Copyright 1995-2013" in bitdefender.tar!/bitdefender/lib/libz.so.1.2.8

## 79. zlib 1.2.11 (third-party, static-embedded, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/guster/gusterupd`, `opt/bit/bitdefender.tar!/bitdefender/guster/sav/sav.so`, `opt/bit/bitdefender.tar!/bitdefender/lib/libbdnc.so`
- version basis: " deflate 1.2.11 Copyright 1995-2017" in guster/gusterupd; " inflate 1.2.11 Copyright 1995-2017 Mark Adler" in guster/sav/sav.so and lib/libbdnc.so

## 80. libssh2 1.6.0 (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libssh2.so.1.0.1`
- version basis: "SSH-2.0-libssh2_1.6.0" in bitdefender.tar!/bitdefender/lib/libssh2.so.1.0.1

## 81. jemalloc 5.0.1 (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libjemalloc.so.2`
- version basis: "5.0.1-0-g896ed3a8b3f41998d4fb4d625d30ac63ef2d51fb" in bitdefender.tar!/bitdefender/lib/libjemalloc.so.2

## 82. mbedtls 2.13.0 (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libmbedtls.so.2.13.0`, `opt/bit/bitdefender.tar!/bitdefender/lib/libmbedcrypto.so.2.13.0`, `opt/bit/bitdefender.tar!/bitdefender/lib/libmbedx509.so.2.13.0`
- version basis: file names libmbedtls.so.2.13.0 / libmbedcrypto.so.2.13.0 / libmbedx509.so.2.13.0 (match upstream mbed TLS numbering; sonames .12/.3/.0)

## 83. jansson (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libjansson.so.4.11.1`
- version basis: not stated in image
- external version (not from image): 2.11 (libtool 4.11.1 mapping)
- notes: libjansson.so.4.11.1 is libtool numbering, not a jansson release; no version string.

## 84. libupnp 1.8.4 (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libupnp.so.13.0.0`, `opt/bit/bitdefender.tar!/bitdefender/lib/libixml.so.10.0.1`
- version basis: "%s/%s, UPnP/1.0, Portable SDK for UPnP devices/1.8.4" in bitdefender.tar!/bitdefender/lib/libupnp.so.13.0.0
- notes: pupnp (Portable SDK for UPnP devices) with its libixml.

## 85. avahi (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libavahi-common.so.3.5.3`, `opt/bit/bitdefender.tar!/bitdefender/lib/libavahi-core.so.7.0.2`
- version basis: not stated in image
- notes: avahi-common/avahi-core libraries (used by Bitdefender bdavahi); file names are libtool numbering, no version string.

## 86. uci (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libuci.so`
- version basis: not stated in image
- notes: OpenWrt UCI library (uci_add_section ...); no version.

## 87. libubox (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libubox.so`
- version basis: not stated in image
- notes: OpenWrt libubox (uloop_*); no version.

## 88. breakpad (third-party, shared-lib, confidence high)

- files: `opt/bit/bitdefender.tar!/bitdefender/lib/libbreakpad_client.so`
- version basis: not stated in image
- notes: Google Breakpad client (google_breakpad::LinuxDumper ...); no version.

## 89. netgear acos kernel modules (vendor, kernel-module, confidence high)

- files: `lib/modules/2.6.36.4brcmarm+/kernel/lib/acos_nat.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/lib/br_dns_hijack.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/lib/ipv6_spi.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/lib/l7_filter.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/lib/AccessCntl.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/lib/MultiSsidCntl.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/lib/nf_conntrack_http.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/lib/thermal_dev.ko`, `lib/modules/2.6.36.4brcmarm+/kernel/lib/ubd.ko`
- version basis: not stated in image (vendor component, not scored for version)
- notes: NETGEAR/Ambit ACOS out-of-tree modules: acos_nat ("Ambit AGNAT library"), br_dns_hijack, ipv6_spi, l7_filter, AccessCntl, MultiSsidCntl, nf_conntrack_http, thermal_dev, ubd.

## 90. netgear readycloud (rcagent) (vendor, program, confidence high)

- files: `opt/rcagent/cgi/rccommand.cgi`, `opt/rcagent/cgi_processor`, `opt/rcagent/downloader`, `opt/rcagent/nas_service`, `opt/rcagent/rcagentd`, `usr/lib/libreadycloud.so`, `usr/lib/rclibrary.so`, `www/cgi-bin/readycloud_control.cgi`
- version basis: not stated in image (vendor component, not scored for version)
- notes: ReadyCLOUD agent (rcagentd, cgi_processor, downloader, nas_service, rccommand.cgi) and libraries ("readycloud_last_fw_version").

## 91. netgear readyshare remote (leafp2p, remote) (vendor, program, confidence high)

- files: `opt/leafp2p/leafp2p`, `opt/remote/remote`, `opt/remote/run_remote`
- version basis: not stated in image (vendor component, not scored for version)
- notes: ReadySHARE Remote peer-to-peer agent ("LeafNetsRegWebServiceV3", leafuser_). Originates from Leaf Networks; treated as NETGEAR-owned. Embeds gSOAP 2.7.

## 92. netgear xagent / genie (vendor, program, confidence high)

- files: `opt/xagent/xagent`, `opt/xagent/xagent_control`, `opt/xagent/genie_handler`, `www/cgi-bin/genie.cgi`
- version basis: not stated in image (vendor component, not scored for version)
- notes: NETGEAR cloud agent "release-3.3.4_R8000_fc396c9_nvram" and genie handlers.

## 93. netgear armor integration (upAgent, bdbroker clients) (vendor, program, confidence high)

- files: `bin/upAgent`, `usr/lib/libbdbroker_util.so`, `usr/sbin/bdbroker-client`, `usr/sbin/bdbroker-client-thread`, `usr/sbin/bd_va_scan_memory`
- version basis: not stated in image (vendor component, not scored for version)
- notes: NETGEAR glue to the Bitdefender agent (UPCL_DMSG, bd_box_register_to_cloud); upAgent statically embeds libcurl 7.36.0 and cJSON.

## 94. netgear acos core (rc, httpd, upnpd, libacos_shared, libnvram, libshared ...) (vendor, program, confidence high)

- files: `lib/libcal.so`, `sbin/acos_service`, `sbin/bd`, `sbin/gpio`, `sbin/htmlget`, `sbin/mstat`, `sbin/rc`, `sbin/ubdcmd`, `sbin/wwan`, `usr/lib/libacos_shared.so`, `usr/lib/libnat.so`, `usr/lib/libnvram.so`, `usr/lib/libshared.so`, `usr/sbin/acl_logd`, `usr/sbin/acos_md`, `usr/sbin/arp_check`, `usr/sbin/autoipd`, `usr/sbin/cald`, `usr/sbin/checkDullWan`, `usr/sbin/check_db`, `usr/sbin/check_fw`, `usr/sbin/check_ra`, `usr/sbin/ddnsd`, `usr/sbin/debug_logd`, `usr/sbin/dev_id_api`, `usr/sbin/device_detect`, `usr/sbin/dlnad`, `usr/sbin/dnsRedirectReplyd`, `usr/sbin/dslcheck`, `usr/sbin/email`, `usr/sbin/fbwifi_command`, `usr/sbin/ftpc`, `usr/sbin/gproxy`, `usr/sbin/heartbeat`, `usr/sbin/httpd`, `usr/sbin/lcli`, `usr/sbin/lld_xbox`, `usr/sbin/mevent`, `usr/sbin/mld`, `usr/sbin/modemReset`, `usr/sbin/nvram`, `usr/sbin/outputimage`, `usr/sbin/pot`, `usr/sbin/pppcheck`, `usr/sbin/pppoecd`, `usr/sbin/queryusb`, `usr/sbin/remote_smb_conf`, `usr/sbin/rtsol`, `usr/sbin/scheact`, `usr/sbin/speedtest`, `usr/sbin/swresetd`, `usr/sbin/telnetenabled`, `usr/sbin/tfmeter`, `usr/sbin/timesync`, `usr/sbin/trafficUsageDetailsD`, `usr/sbin/update_device_info`, `usr/sbin/upnpd`, `usr/sbin/usb_disk_port`, `usr/sbin/usb_modeswitch`, `usr/sbin/usbheartbeat`, `usr/sbin/usbportscan`, `usr/sbin/usbreset`, `usr/sbin/wan_debug`, `usr/sbin/wandetect`, `usr/sbin/wlanconfigd`, `usr/sbin/wpsd`
- version basis: not stated in image (vendor component, not scored for version)
- notes: NETGEAR/Foxconn ACOS platform: rc, acos_service, httpd, upnpd ("NETGEAR-UPNP/1.0"), libacos_shared, libnvram ("3.90.23.0"), libshared, libnat, libcal, and helper daemons (wandetect, arp_check, timesync, telnetenabled, ddnsd, pppoecd, usb_modeswitch stub, wpsd, gproxy, mld, rtsol, autoipd, speedtest wrapper, dlnad, email ...).

