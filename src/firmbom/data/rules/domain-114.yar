// firmbom YARA rules, lane 114: Wave 1 embedded Linux userspace: net
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l114_boinc_wrapper {
  meta:
    name = "boinc-wrapper"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "BOINC client no longer exists - exiting" ascii
    $s2 = "task executable %s is not in app version" ascii
    $s3 = "boinc start_worker_signals(): sigaction failed" ascii
    $s4 = "boinc start_worker_thread(): setitimer failed" ascii
  condition:
    3 of ($s*)
}


rule fb_l114_bpfcountd {
  meta:
    name = "bpfcountd"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1  = "Can't create epoll file descriptor." ascii
    $s2  = "an optional prefilter BPF expression, installed in the kernel" ascii
    $s3  = "a the main file where each line contains an id and a bpf" ascii
    $s4  = "filter, seperated by a semicolon" ascii
    $s5  = "size of the capture buffer in bytes" ascii
    $s6  = "path to the unix info socket" ascii
    $s7  = "No interface was was set." ascii
    $s8  = "You have to supply a filterfile -f <file>." ascii
    $s9  = "Can't add pcap to epoll." ascii
    $s10 = "Error while opening the filterfile" ascii
    $s11 = "id: %s; bpf: \"%s\";" ascii
  condition:
    5 of ($s*)
}


rule fb_l114_bwping {
  meta:
    name = "bwping"
    license = "BSD-2-Clause"
    origin = "open-source"
    version = "bwping (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /bwping [0-9]+\.[0-9]+/ ascii
    $s1 = "Usage: %s [-4 | -6] [-B bind_addr] [-I ident] [-T tos(v4) | traf_class(v6)]" ascii
    $s2 = "Periodic: pkts sent/rcvd: %lu/%lu, volume sent/rcvd: %lu/%lu bytes" ascii
    $s3 = "%s: packet has an invalid timestamp" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l114_cgi_io {
  meta:
    name = "cgi-io"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n  = "cgi-io" ascii
    $s1 = "Upload permission denied" ascii
    $s2 = "Access to path denied by ACL" ascii
    $s3 = "Failed to unlink existing file" ascii
    $s4 = "I/O failure while writing target file" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l114_darkstat {
  meta:
    name = "darkstat"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "darkstat (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /darkstat [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Please refer to the darkstat(8) manual page for further" ascii
    $s2 = "no --chroot dir specified, darkstat will not chroot()" ascii
    $s3 = "please read the darkstat manpage, and consider using the -l option" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l114_dawn {
  meta:
    name = "dawn"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "dawn-(?P<version>[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9a-f]{8})/src/"
  strings:
    $v  = /dawn-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9a-f]{8}\/src\// ascii
    $s1 = "DAWN instance built around %s on %s starting..." ascii
    $s2 = "Ignoring network config message with incompatible version string" ascii
    $s3 = "dawn.global.min_probe_count=%d" ascii
    $s4 = "dawn.global.kicking_threshold=%d" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l114_dhtd {
  meta:
    name = "dhtd"
    license = "MIT"
    origin = "open-source"
    version = "DHTd (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\("
  strings:
    $v  = /DHTd [0-9]+\.[0-9]+\.[0-9]+ \(/ ascii
    $s1 = "DHTd is a standalone DHT node for the mainline BitTorrent network." ascii
    $s2 = "PEERFILE: No peers exported. DHTd needs to run at least 5 minutes." ascii
    $s3 = "DHTd Control Program - Send commands to a DHTd instance." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l114_dmapd {
  meta:
    name = "dmapd"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "dmapd/(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/modules"
  strings:
    $v  = /\/usr\/lib\/dmapd\/[0-9]+\.[0-9]+\.[0-9]+\/modules/ ascii
    $s1 = "/var/run/dmapd/dmapd.pid" ascii
    $s2 = "/var/lock/subsys/dmapd" ascii
    $s3 = "/var/db/dmapd" ascii
    $s4 = "libdmapsharing-4.0.so.3" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l114_nlbwmon {
  meta:
    name = "nlbwmon"
    license = "ISC"
    origin = "open-source"
  strings:
    $s1 = "/var/run/nlbwmon.sock" ascii
    $s2 = "/usr/share/nlbwmon/db" ascii
    $s3 = "/usr/share/nlbwmon/protocols" ascii
    $s4 = "Unable to handle '%s' command: %s" ascii
    $s5 = "Unable to load existing database: %s" ascii
  condition:
    3 of ($s*)
}


rule fb_l114_nodogsplash {
  meta:
    name = "nodogsplash"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "Nodogsplash version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /This is Nodogsplash version [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "/etc/nodogsplash/nodogsplash.conf" ascii
    $s2 = "/etc/nodogsplash/htdocs" ascii
    $s3 = "Failed to wait for nodogsplash thread." ascii
    $s4 = "Unsupported iptables version v%d.%d.%d, needs at least v%d.%d.%d." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l114_olsrd {
  meta:
    name = "olsrd"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n  = "usage: olsrd [-f <configfile>]" ascii
    $s1 = "Node %s is publishing your ip %s as HNA!" ascii
    $s2 = "Node %s is publishing your ip %s as MID!" ascii
    $s3 = "You might have another node with main ip %s in the mesh!" ascii
    $s4 = "Egress speed file line %d uses invalid syntax: line is ignored (%s)" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l114_softflowd {
  meta:
    name = "softflowd"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "/var/run/softflowd.ctl" ascii
    $s2 = "/var/run/softflowd.pid" ascii
    $s3 = "This is %s version %s. Valid commandline options:" ascii
    $s4 = "Flows expired: %lu (%lu forced)" ascii
    $s5 = "Unable to find unprivileged user" ascii
  condition:
    3 of ($s*)
}


rule fb_l114_tac_plus {
  meta:
    name = "tac_plus"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "tac_plus server %s starting" ascii
    $s2 = "/var/log/tac_plus.acct" ascii
    $s3 = "/var/run/tac_plus.pid" ascii
    $s4 = "dump_tacacs_pak: unrecognized header type %d" ascii
    $s5 = "Usage: tac_plus -C <config_file>" ascii
  condition:
    3 of ($s*)
}


rule fb_l114_tang {
  meta:
    name = "tang"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Error generating JWK with alg %s" ascii
    $s2 = "Error saving JWK to file (%s)" ascii
    $s3 = "Unable to set permissions for JWK file (%s)" ascii
    $s4 = "Usage: %s [OPTIONS] <jwkdir>" ascii
    $s5 = "../src/tangd.c" ascii
  condition:
    3 of ($s*)
}


rule fb_l114_taskwarrior {
  meta:
    name = "taskwarrior"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Unrecognized Taskwarrior file format or blank line in data." ascii
    $s2 = "# Taskwarrior program configuration file." ascii
    $s3 = "# Taskwarrior will read this file, determine what changed, and apply" ascii
    $s4 = "Taskwarrior no longer supports file format 1, originally used between 27 November 2006 and 31 December 2007." ascii
  condition:
    2 of ($s*)
}


rule fb_l114_tcpproxy {
  meta:
    name = "tcpproxy"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    version = "tcpproxy version (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /tcpproxy version [0-9]+\.[0-9]+/ ascii
    $s1 = "/etc/tcpproxy.conf" ascii
    $s2 = "syslog:3,tcpproxy,daemon" ascii
    $s3 = "tcpproxy.log" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l114_telnet {
  meta:
    name = "telnet"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "Will send carriage returns as telnet <CR><LF>." ascii
    $s2 = "Telnet rlogin escape character is '%s'." ascii
    $s3 = "Telnet escape character is '%s'." ascii
    $s4 = "skip reading of ~/.telnetrc file" ascii
    $s5 = "telnet: connect to address %s: %s" ascii
  condition:
    3 of ($s*)
}


rule fb_l114_tinyionice {
  meta:
    name = "tinyionice"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "tinyionice (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /tinyionice [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Try 'tinyionice --help' for more information." ascii
    $s2 = "tinyionice [options] -P <pgid>..." ascii
    $s3 = "tinyionice [options] -u <uid>..." ascii
    $s4 = "tinyionice [options] -p <pid>..." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l114_torsocks {
  meta:
    name = "torsocks"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "DEBUG torsocks[%ld]: Setting up a connection to the Tor network on fd %d" ascii
    $s2 = "Unable to lookup symbols in libc.so.6(%s)" ascii
    $s3 = "Logging subsystem initialized. Level %d, file %s, time %d" ascii
    $s4 = "TORSOCKS_ALLOW_INBOUND" ascii
    $s5 = "TORSOCKS_ISOLATE_PID" ascii
  condition:
    3 of ($s*)
}
rule fb_l114_zerotier {
  meta:
    name = "zerotier"
    license = "BSL-1.1"
    origin = "open-source"
  strings:
    $s1 = "ZeroTier packet type counts" ascii
    $s2 = "ZeroTier packet errors" ascii
    $s3 = "number of bytes ZeroTier has transmitted or received" ascii
    $s4 = "Failed to pin tap thread %d to core %d: %s" ascii
  condition:
    3 of ($s*)
}
