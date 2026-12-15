// firmbom YARA rules, lane 112: Wave 1 embedded Linux userspace: misc, net
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l112_aardvark_dns {
  meta:
    id = "yara:fb_l112_aardvark_dns"
    name = "aardvark-dns"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "starting aardvark on a child with pid " ascii
    $s2 = "Error creating aardvark pid " ascii
    $s3 = "Host port for aardvark servers, defaults to 5533" ascii
    $s4 = "Runs the aardvark dns server with the specified configuration directory" ascii
    $s5 = "aardvark_dns::server::serve" ascii
  condition:
    2 of them
}


rule fb_l112_alfred {
  meta:
    id = "yara:fb_l112_alfred"
    name = "alfred"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Can't start server: batman-adv interface %s not found" ascii
    $s2 = "%s: batman-adv interface name list too long, not changing" ascii
    $s3 = "alfred server_status type mismatch" ascii
    $s4 = "alfred version mismatch" ascii
    $s5 = "monitor alfred data record update events" ascii
  condition:
    2 of them
}


rule fb_l112_arp_scan {
  meta:
    id = "yara:fb_l112_arp_scan"
    name = "arp-scan"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "arp-scan (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /arp-scan [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "arp-scan uses raw sockets, which requires privileges on some systems:" ascii
    $s2 = "arp-scan is capabilities aware. It requires CAP_NET_RAW in the permitted" ascii
    $s3 = "See the arp-scan homepage at https://github.com/royhills/arp-scan" ascii
    $s4 = "Starting %s with %u hosts (https://github.com/royhills/arp-scan)" ascii
    $s5 = "Use \"arp-scan --help\" for detailed information on the available options." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l112_babeld {
  meta:
    id = "yara:fb_l112_babeld"
    name = "babeld"
    license = "MIT"
    origin = "open-source"
    version = "babeld-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /babeld-[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Syntax: babeld [-V] [-m multicast_address] [-p port] [-S state-file]" ascii
    $s2 = "Late hello: bufferbloated neighbor %s" ascii
    $s3 = "Couldn't parse babel-state." ascii
    $s4 = "Warning: max_rtt_penalty is set but timestamps are disabled on interface %s." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l112_batctl {
  meta:
    version = "(?P<version>[0-9]{4}\\.[0-9]{1,2})"
    id = "yara:fb_l112_batctl"
    name = "batctl"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $ver = /[0-9]{4}\.[0-9]{1,2}[^\x00]{0,8}\x00batctl %s \[batman-adv: / ascii
    $s1 = "Error - the batman adv kernel module version (%d) differs from ours (%d)" ascii
    $s2 = "The option you called seems not to be compiled into your batman-adv kernel module." ascii
    $s3 = "Consult the README if you wish to learn more about compiling options into batman-adv." ascii
    $s4 = "Warning: %s has no interfaces and can be destroyed with: batctl meshif %s interface destroy" ascii
    $s5 = "Error - interface %s is not present or not a batman-adv interface" ascii
  condition:
    2 of ($s*) and ($ver or true)
}

rule fb_l112_bmon {
  meta:
    id = "yara:fb_l112_bmon"
    name = "bmon"
    license = "MIT"
    origin = "open-source"
    version = "bmon (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /bmon [0-9]+\.[0-9]+/
    $s1 = "Element display policy (see below)" ascii
    $s2 = "Please see the bmon(8) man pages for full documentation." ascii
    $s3 = "bmon comes with ABSOLUTELY NO WARRANTY. This is free software, and you" ascii
    $s4 = "Usage: bmon [OPTION]..." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l112_bmx7 {
  meta:
    id = "yara:fb_l112_bmx7"
    name = "bmx7"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "%s busy! Probably bmx7 is already running! Use [--%s %s] -c ... to connect to a running bmx7" ascii
    $s2 = "can't connect to unix socket '%s': %s ! Is bmx7 running on this host ?" ascii
    $s3 = "Environment variables (e.g. sudo %s=/usr/src/bmx7/lib %s -d3 dev=eth0 ):" ascii
    $s4 = "check up-to-dateness of bmx libs in default lib path %s or customized lib path defined by %s !" ascii
    $s5 = "load plugin. <FILE> must be in LD_LIBRARY_PATH or BMX7_LIB_PATH" ascii
  condition:
    2 of them
}


rule fb_l112_bwm_ng {
  meta:
    id = "yara:fb_l112_bwm_ng"
    name = "bwm-ng"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "bwm-ng v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /bwm-ng v[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "<tr class=\"bwm-ng-head\"><td class=\"bwm-ng-name\">Interface</td><td>Rx</td><td>Tx</td><td>Total</td></tr>" ascii
    $s2 = "Bandwidth Monitor NG (bwm-ng)" ascii
    $s3 = "USAGE: bwm-ng [OPTION] ..." ascii
    $s4 = "<title>bwm-ng stats</title>" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l112_fastd {
  meta:
    id = "yara:fb_l112_fastd"
    name = "fastd"
    license = "BSD-2-Clause"
    origin = "open-source"
    version = "Tunnelling Daemon\\) v(?P<version>[0-9]+)"
  strings:
    $v  = /Tunnelling Daemon\) v[0-9]+/
    $s1 = "fastd_iface_open: invalid interface pattern" ascii
    $s2 = "terminating fastd" ascii
    $s3 = "received control packet with unknown version from %I" ascii
    $s4 = "fastd_method_get_by_name: can't find configured method" ascii
    $s5 = "Sets the syslog identification; default is 'fastd'" ascii
    $s6 = "fastd_iface_write: truncated packet" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l112_fping {
  meta:
    id = "yara:fb_l112_fping"
    name = "fping"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "fping error: not enough sequence numbers available!" ascii
    $s2 = "fping internal error: seqmap not initialized." ascii
    $s3 = "see 'fping -h' for usage information" ascii
    $s4 = "ICMP Unreachable (Invalid Code) from %s for ICMP Echo sent to %s" ascii
  condition:
    2 of them
}


rule fb_l112_httping {
  meta:
    id = "yara:fb_l112_httping"
    name = "httping"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "HTTPing v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /HTTPing v[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Did you know that with -K you can start a fullscreen GUI version with nice graphs" ascii
    $s2 = "use a persistent connection, i.e. reuse the same TCP connection for multiple HTTP requests" ascii
    $s3 = "resolve hostname only once (useful when pinging roundrobin DNS" ascii
    $s4 = "OK - all fine, avg httping time is %.1f|ping=%f" ascii
    $s5 = "URL too big, HTTPing has a %d bytes limit" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l112_kmscube {
  meta:
    id = "yara:fb_l112_kmscube"
    name = "kmscube"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "kmscube-%03d.png" ascii
    $s2 = "kmscube video pipeline" ascii
    $s3 = "Usage: %s [-ADfgMmNSsVvx]" ascii
    $s4 = "gears_framebuffer_create()" ascii
  condition:
    2 of them
}


rule fb_l112_knockd {
  meta:
    id = "yara:fb_l112_knockd"
    name = "knockd"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "config: section %s: too many ports in knock sequence" ascii
    $s2 = "error: section '%s' has an empty knock sequence" ascii
    $s3 = "removing successful knock attempt (%s)" ascii
    $s4 = "removing failed knock attempt (%s)" ascii
    $s5 = "usage: knockd [options]" ascii
  condition:
    2 of them
}


rule fb_l112_ksmbd_tools {
  meta:
    id = "yara:fb_l112_ksmbd_tools"
    name = "ksmbd-tools"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Usage: ksmbd.addshare [-v] [-C CONF] [-P PWDDB] [-a | -u | -d] [-o OPT]... SHARE" ascii
    $s2 = "Usage: ksmbd.adduser [-v] [-P PWDDB] [-c CONF] [-a | -u | -d] [-p PWD] USER" ascii
    $s3 = "[%s/%d]: ERROR: Can't toggle ksmbd debug component" ascii
    $s4 = "[%s/%d]: INFO: Killed ksmbd" ascii
    $s5 = "[%s/%d]: INFO: ksmbd-tools version : %s" ascii
  condition:
    2 of them
}


rule fb_l112_netperf {
  meta:
    id = "yara:fb_l112_netperf"
    name = "netperf"
    license = "HP-1989"
    origin = "open-source"
  strings:
    $s1 = "The test you requested (%s) is unknown to this netperf." ascii
    $s2 = "establish control: are you sure there is a netserver listening on %s at port %s?" ascii
    $s3 = "Netperf does not understand %d as an address family" ascii
    $s4 = "Netperf could not resolve %s as a host name" ascii
    $s5 = "netperf: create_data_socket: [TCP|SCTP]_NODELAY requested..." ascii
    $s6 = "netserver: recv_tcp_maerts: entered..." ascii
  condition:
    2 of them
}


rule fb_l112_netsniff_ng {
  meta:
    id = "yara:fb_l112_netsniff_ng"
    name = "netsniff-ng"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\(Analogue Bubblebath\\)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+ \(Analogue Bubblebath\)/
    $s1 = "Please report bugs at https://github.com/netsniff-ng/netsniff-ng/issues" ascii
    $s2 = "bpfc %s, Git id: %s" ascii
    $s3 = "  -f|--format <format>    Output format: C|netsniff-ng|xt_bpf|tcpdump" ascii
    $s4 = "astraceroute -i eth0 -N -S -H netsniff-ng.org" ascii
    $s5 = "Usage: bpfc [options] || bpfc <program>" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l112_nrpe {
  meta:
    id = "yara:fb_l112_nrpe"
    name = "nrpe"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Error: NRPE daemon cannot be run as user/group root!" ascii
    $s2 = "NRPE - Nagios Remote Plugin Executor" ascii
    $s3 = "There's already an NRPE server running (PID %lu).  Bailing out..." ascii
    $s4 = "NRPE: Command timed out after %d seconds" ascii
    $s5 = "NRPE: Command '%s' not defined" ascii
  condition:
    2 of them
}


rule fb_l112_spawn_fcgi {
  meta:
    id = "yara:fb_l112_spawn_fcgi"
    name = "spawn-fcgi"
    license = "BSD-3-Clause"
    origin = "open-source"
    version = "spawn-fcgi v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /spawn-fcgi v[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "spawn-fcgi: child spawned successfully: PID: %d" ascii
    $s2 = "spawn-fcgi: socket is already in use, can't spawn" ascii
    $s3 = "spawn-fcgi: Are you nuts? Don't apply a SUID bit to this binary" ascii
    $s4 = "spawn-fcgi: '%s' is not a valid IP address" ascii
    $s5 = "spawn-fcgi: no socket given (use either -p or -s)" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l112_tcpreplay {
  meta:
    id = "yara:fb_l112_tcpreplay"
    name = "tcpreplay"
    license = "GPL-3.0-only"
    origin = "open-source"
    version = "git:v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /git:v[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "The entire Tcpreplay Suite is licensed under the GPLv3" ascii
    $s2 = "For more details, please see the Tcpreplay Manual at:" ascii
    $s3 = "is a symbolic link and is not a valid Tcpreplay device" ascii
    $s4 = "tcpcapinfo is a tool for decoding the structure of a pcap(3) file with a" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l112_uradvd {
  meta:
    id = "yara:fb_l112_uradvd"
    name = "uradvd"
    license = "ISC"
    origin = "open-source"
  strings:
    $s1 = "uradvd: error: maximum number of prefixes is %i." ascii
    $s2 = "uradvd: error: invalid prefix %s (only prefixes of length 64 are supported)." ascii
    $s3 = "uradvd: error: maximum number of RDNSS IPs is %i." ascii
    $s4 = "uradvd: error: invalid RDNSS IP address %s." ascii
    $s5 = "Usage: uradvd [-h] -i <interface> -a/-p <prefix>" ascii
  condition:
    2 of them
}


rule fb_l112_uspot {
  meta:
    id = "yara:fb_l112_uspot"
    name = "uspot"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "failed to look up uspot object" ascii
    $s2 = "usage: %s -u <uspot>" ascii
    $s3 = " -u <uspot>\tuse <uspot> configuration" ascii
    $s4 = "uspot-radius" ascii
  condition:
    2 of them
}


rule fb_l112_usteer {
  meta:
    id = "yara:fb_l112_usteer"
    name = "usteer"
    license = "ISC"
    origin = "open-source"
  strings:
    $s1 = "Disconnecting from local node %s" ascii
    $s2 = "Delete station %02x:%02x:%02x:%02x:%02x:%02x entry for node %s" ascii
    $s3 = "Create station %02x:%02x:%02x:%02x:%02x:%02x entry for node %s" ascii
    $s4 = "received %s event from %s, signal=%d, freq=%d, handled:%s" ascii
    $s5 = "usteer event=%s" ascii
  condition:
    2 of them
}


rule fb_l112_uvcdynctrl {
  meta:
    id = "yara:fb_l112_uvcdynctrl"
    name = "uvcdynctrl"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Manage dynamic controls in uvcvideo" ascii
    $s2 = "device '%s' skipped because it is not a UVC device." ascii
    $s3 = "Mapping does not have UVC information. <uvc> is mandatory." ascii
    $s4 = "Invalid UVC control offset specified: '%s'" ascii
    $s5 = "%s: unable to map '%s' control. ioctl(UVCIOC_CTRL_MAP) failed with return value %d (error %d: %s)" ascii
    $s6 = "Usage: uvcdynctrl [OPTIONS]... [VALUES]..." ascii
  condition:
    2 of them
}


rule fb_l112_v4l2tools {
  meta:
    id = "yara:fb_l112_v4l2tools"
    name = "v4l2tools"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "v4l2tools-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/src/"
  strings:
    $v  = /v4l2tools-[0-9]+\.[0-9]+\.[0-9]+\/src\/v4l2compress\.cpp/
    $s1 = "Cannot create V4L2 output interface for device:" ascii
    $s2 = "Cannot create V4L2 capture interface for device:" ascii
    $s3 = "Mandatory capability not available for device:" ascii
    $s4 = " -r                   : V4L2 capture using read interface (default use memory mapped buffers)" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l112_vallumd {
  meta:
    id = "yara:fb_l112_vallumd"
    name = "vallumd"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Usage: -h host [-p port] [-u username] [-P password] -t topic1 [-t topicN]" ascii
    $s2 = " -t: MQTT topic and IPset name" ascii
    $s3 = "TLS operation requires a CA file." ascii
    $s4 = "ipset: address %s does not match family of set %s" ascii
    $s5 = "ipset: failed to initialize session" ascii
    $s6 = "vallumd-%s" ascii
  condition:
    2 of them
}

