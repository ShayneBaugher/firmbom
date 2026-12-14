// firmbom YARA rules, lane 113: Wave 1 embedded Linux userspace: net
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l113_ampr_ripd {
  meta:
    id = "yara:fb_l113_ampr_ripd"
    name = "ampr-ripd"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "AMPR RIPv2 daemon (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /AMPR RIPv2 daemon [0-9]\.[0-9]\.[0-9] by Marius/ ascii
    $s1 = "Password auth requested but no password found in first RIPv2 message." ascii
    $s2 = "Hostname usage found in ignore list - will do lookups after RIP update." ascii
    $s3 = "/var/lib/ampr-ripd/encap.txt" ascii
    $s4 = "Forward not possible on the ingress tunnel interface: forward disabled." ascii
    $s5 = "Ignored RIP version %d packet (only accept version 2)." ascii
    $s6 = "Waiting for RIPv2 broadcasts..." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l113_apfree_wifidog {
  meta:
    id = "yara:fb_l113_apfree_wifidog"
    name = "apfree-wifidog"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "This is WiFiDog version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /This is WiFiDog version [0-9]\.[0-9]{2}\.[0-9]{4}/ ascii
    $s1 = "/etc/apfree.ca" ascii
    $s2 = "/etc/apfree.crt" ascii
    $s3 = "init_apfree_wifidog_cert" ascii
    $s4 = "apfree-wifidog-7.08.2035/src/gateway.c" ascii
    $s5 = "nft_wifidogx_dhcp_redirect_script" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l113_apinger {
  meta:
    id = "yara:fb_l113_apinger"
    name = "apinger"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "Alarm Pinger (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Alarm Pinger [0-9]\.[0-9]\.[0-9] \(c\) 2002/ ascii
    $s1 = "Starting Alarm Pinger, apinger(%i)" ascii
    $s2 = "Alien echo-reply received from %s. Expected %i, received %i" ascii
    $s3 = "Lost packet count mismatch (%i(recently_lost) != %i(really_lost))!" ascii
    $s4 = "Recent avg. delay: %4.3fms" ascii
    $s5 = "SIGUSR1 received, writing status." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l113_ipvsadm {
  meta:
    id = "yara:fb_l113_ipvsadm"
    name = "ipvsadm"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "ipvsadm v(?P<version>[0-9]+\\.[0-9]+) "
  strings:
    $v  = /ipvsadm v[0-9]\.[0-9]{1,2} [0-9]{4}\/[0-9]{2}\/[0-9]{2}/ ascii
    $s1 = "Are you sure that IP Virtual Server is built in the kernel or as module?" ascii
    $s2 = "Warning: IPVS version mismatch: " ascii
    $s3 = "requires minimum IPVS version %d.%d.%d" ascii
    $s4 = "One-Packet Scheduling is only for UDP virtual services" ascii
    $s5 = "output of current IPVS connections" ascii
    $s6 = "Can't initialize ipvs: %s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l113_linknx {
  meta:
    id = "yara:fb_l113_linknx"
    name = "linknx"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "linknx (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /linknx [0-9]\.[0-9]\.[0-9]\.[0-9]{1,3}/ ascii
    $s1 = "KnxConnection: Group socket opened. Waiting for messages." ascii
    $s2 = "KnxConnection: TelegramListener already registered" ascii
    $s3 = "LinKNX -- KNX home automation platform" ascii
    $s4 = "read configuration from file (default: /var/lib/linknx/linknx.xml)" ascii
    $s5 = "(PROGRAM ERROR) No version known!?" ascii
    $s6 = "Failed to open knxConnection url." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l113_mactelnetd {
  meta:
    id = "yara:fb_l113_mactelnetd"
    name = "mac-telnet-server"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "MAC-Telnet Daemon (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /MAC-Telnet Daemon [0-9]\.[0-9]\.[0-9]/ ascii
    $s1 = "Login failed, incorrect username or password" ascii
    $s2 = "The server does not support standard MAC-Telnet Protocol. Please try using MAC-SSH instead." ascii
    $s3 = "Drop privileges (-U) option ignored. Standard MAC-Telnet is not compatible with this option." ascii
    $s4 = "(%d) Connection closed because interface %s is gone." ascii
    $s5 = "MNDP: Error binding to 0.0.0.0:%s, %s" ascii
    $s6 = "/var/etc/mactelnetd.users" ascii
  condition:
    $v and 2 of ($s*)
}

// END

rule fb_l113_mdnsd {
  meta:
    id = "yara:fb_l113_mdnsd"
    name = "mdnsd"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "/etc/mdnsd.conf" ascii
    $s1 = "mDNSPlatformTCPSocket: no memory for socket" ascii
    $s2 = "mDNSPlatformSendUDP got error %d (%s) sending packet to %#a" ascii
    $s3 = "WARNING: mdnsd continuing as root because setuid to \"nobody\" failed with %s" ascii
    $s4 = "Excessive name conflicts (%lu) for %##s (%s); rate limiting in effect" ascii
    $s5 = "Registered interface %s" ascii
    $s6 = "mDNSPosixProcessFDSet" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l113_ncp {
  meta:
    id = "yara:fb_l113_ncp"
    name = "ncp"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "ncp-lowfat-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /ncp-lowfat-[0-9]\.[0-9]\.[0-9]/ ascii
    $s1 = "server mode.  waiting for connection." ascii
    $s2 = "usage: server mode: ncp hostname filename [filename...]" ascii
    $s3 = "Written by Felix von Leitner <felix-ncp@fefe.de>" ascii
    $s4 = "client mode: ncp" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l113_ndptool {
  meta:
    id = "yara:fb_l113_ndptool"
    name = "ndptool"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1  = "NDP payload len %zu, from addr: %s, iface: %s" ascii
    $s2  = "  Managed address configuration: %s" ascii
    $s3  = "  Recursive DNS Servers: " ascii
    $s4  = "  DNS Search List: " ascii
    $s5  = "Invalid message type \"%s\" selected" ascii
    $s6  = "Message type must be selected" ascii
    $s7  = "Interface name must be selected" ascii
    $s8  = "Failed to open ndp: %s" ascii
    $s9  = "Available commands:" ascii
    $s10 = "Interface \"%s\" does not exist" ascii
    $s11 = "Failed to register msgrcv handler" ascii
  condition:
    5 of them
}


rule fb_l113_netavark {
  meta:
    id = "yara:fb_l113_netavark"
    name = "netavark"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Removing subnet NETAVARK_FORWARD" ascii
    $s2 = "Error caching the lease: /run/containers/networks" ascii
    $s3 = "/usr/libexec/podman/aardvark-dns" ascii
    $s4 = "netavark_portfwd" ascii
    $s5 = "Could not unlock cache. A thread was poisoned" ascii
  condition:
    3 of them
}


rule fb_l113_nqptp {
  meta:
    id = "yara:fb_l113_nqptp"
    name = "nqptp"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $ver = /[0-9]\.[0-9]\.[0-9]{1,2}\x00/ ascii
    $s1 = "Version: %s. Shared Memory Interface Version: smi" ascii
    $s0 = "Cannot select a suitable priority for pinging clock %llx at %s." ascii
    $s2 = "nqptp does not have permission to access port %u." ascii
    $s3 = "Attempt to awaken a silent clock %llx, index %u, at follow_up_number %u at IP %s for client" ascii
    $s4 = "Silent clock %llx detected, index %u, at follow_up_number %u at IP %s" ascii
    $s5 = "FollowUp TLV truncated -- no room for TLV header" ascii
    $s6 = "Follow_Up Information TLV -- cumulativeScaledRateOffset" ascii
  condition:
    $ver and 2 of ($s*)
}


rule fb_l113_pixiewps {
  meta:
    id = "yara:fb_l113_pixiewps"
    name = "pixiewps"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Pixiewps %s WPS pixie-dust attack tool" ascii
    $s2 = "pixiewps -e <pke> -s <e-hash1> -z <e-hash2> -S -n <e-nonce> -m <r-nonce> -b <e-bssid>" ascii
    $s3 = "Looks like you have some interesting data! Please consider contributing with your data to improve pixiewps" ascii
    $s4 = "Options --dh-small and --pkr are mutually exclusive!" ascii
    $s5 = "Small DH keys is not supported for mode %d!" ascii
    $s6 = "Starting and Ending points must be different!" ascii
  condition:
    2 of them
}


rule fb_l113_ptunnel_ng {
  meta:
    id = "yara:fb_l113_ptunnel_ng"
    name = "ptunnel-ng"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "ptunnel-ng (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /ptunnel-ng [0-9]\.[0-9]{1,2}/ ascii
    $s1 = "Dropping duplicate proxy session request with ID %d and seq %d." ascii
    $s2 = "Dropping proxy session request - we are not a proxy!" ascii
    $s3 = "Starting new session to %s:%d with ID %d" ascii
    $s4 = "Ping proxy is listening in %s mode." ascii
    $s5 = "Dropping tunnel to %s:%d due to inactivity." ascii
    $s6 = "Set ptunnel magic hexadecimal number. (32-bit unsigned)" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l113_sscep {
  meta:
    id = "yara:fb_l113_sscep"
    name = "sscep"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "sscep-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/src/"
  strings:
    $v  = /sscep-[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\/src\// ascii
    $s1 = "%s: starting sscep, version %s" ascii
    $s2 = "%s: missing nextCA certificate chain filename (-C)" ascii
    $s3 = "%s: scep caps bitmask: 0x%04x" ascii
    $s4 = "%s: selfsigned certificate written as %s" ascii
    $s5 = "%s: server response status code: %d, MIME header: %s" ascii
    $s6 = "%s: generating selfsigned certificate" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l113_sshfs {
  meta:
    id = "yara:fb_l113_sshfs"
    name = "sshfs"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]{1,2}\x00SSHFS version/ ascii
    $s1 = "SSHFS version %s" ascii
    $s2 = "FUSE library version %s" ascii
    $s3 = "warning: failed to set TCP_NODELAY" ascii
    $s4 = "Warning: server uses version: %i, we support: %i" ascii
    $s5 = "sshfs: bad mount point `%s': %s" ascii
    $s6 = "-osubtype=sshfs,fsname=%s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l113_sslh {
  meta:
    id = "yara:fb_l113_sslh"
    name = "sslh"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "sslh (?P<version>[0-9]+\\.[0-9]+)-[0-9]"
  strings:
    $v  = /sslh [0-9]\.[0-9]{1,2}-[0-9]/ ascii
    $s1 = "Usage of 'ssl' setting is deprecated and will be removed in v1.21. Please use 'tls' instead" ascii
    $s2 = "Received SSL 3.0 handshake without extensions" ascii
    $s3 = "Received SSL %d.%d handshake which cannot be parsed." ascii
    $s4 = "--on-timeout: connect to specified address upon timeout" ascii
    $s5 = "line %d: Illegal protocol description (missing name, host or port)" ascii
    $s6 = "connection from %s(%s): access denied" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l113_tcpbridge {
  meta:
    id = "yara:fb_l113_tcpbridge"
    name = "tcpbridge"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]\x00tcpbridge version/ ascii
    $s1 = "tcpbridge is a tool for selectively bridging network traffic across two" ascii
    $s2 = "Fatal Error: Unable to parse include/exclude rule: %s" ascii
    $s3 = "Fatal Error: Whoa tiger!  You don't want to use %s twice!" ascii
    $s4 = "Fatal Error: Unable to connect to netmap interface %s. Ensure netmap module is installed" ascii
    $s5 = "Unable to parse --srcipmap=%s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l113_tinysvcmdns {
  meta:
    id = "yara:fb_l113_tinysvcmdns"
    name = "tinysvcmdns"
    origin = "open-source"
    license = "GPL-2.0-only"
  strings:
    $s1 = "tinysvcmdns: mdnsd_start() failed" ascii
    $s2 = "tinysvcmdns: getifaddrs() failed" ascii
    $s3 = "tinysvcmdns: no non-loopback interface found" ascii
    $s4 = "Announcing services. Press Ctrl-C to exit" ascii
    $s5 = "Stopped announcing services." ascii
    $s6 = "* /usr/libexec/sftp-server exists; assuming port 22" ascii
  condition:
    2 of ($s*)
}


rule fb_l113_usbip_lib {
  meta:
    id = "yara:fb_l113_usbip"
    name = "usbip"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "%s: %s: please load usbip-core.ko and usbip-host.ko!" ascii
    $s2 = "%s: %s: please load usbip-core.ko and usbip-vudc.ko!" ascii
    $s3 = "%s: %s: Cannot read vudc device descr file: %s" ascii
    $s4 = "%s: %s: busid length %i >= %lu or < 0" ascii
    $s5 = "%s: %s: udev_device_new_from_subsystem_sysname %s failed" ascii
    $s6 = "%s: %s: Product/Subclass spec without prior Vendor/Class spec at line %u" ascii
  condition:
    3 of ($s*)
}


rule fb_l113_vtun {
  meta:
    id = "yara:fb_l113_vtun"
    name = "vtun"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "vtund <-s|-i> [-f file] [-P port] [-L local address]" ascii
    $s2 = "vtund [-f file] [-q] [-p] [-m] [-t timeout] <host profile> <server address>" ascii
    $s3 = "Remote server using older encryption." ascii
    $s4 = "Killing old connection (process %d)" ascii
    $s5 = "Unable to remove stale lock %s" ascii
    $s6 = "VTUN server ver %s (%s)" ascii
    $s7 = "Remote Server sends %s." ascii
  condition:
    3 of ($s*)
}

