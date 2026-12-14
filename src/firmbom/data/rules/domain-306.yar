// firmbom YARA rules, lane 306: Wave 3 version depth: release versions for existing signatures (network)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l306_comgt {
  meta:
    extends = "comgt"
    version = "(?P<version>[0-9]{1,2}\\.[0-9]{1,2})\\x00+comgt version"
  strings:
    $v  = /[0-9]{1,2}\.[0-9]{1,2}\x00{1,8}comgt version %s Copyright Paul Hardwick/
    $s1 = "comgt doesn't speak spanish" ascii
    $s2 = "Type 'comgt help' for more information" ascii
    $s3 = "comgt %c%c:%c%c:%c%c -> %s" ascii
    $s4 = "comgt Usage: " ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l306_pptpd {
  meta:
    extends = "pptpd"
    version = "(?P<version>[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3})\\x00"
  strings:
    $v  = /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\x00{1,8}\x0apptpd v%s/
    $s1 = "Usage: pptpd [options], where options are:" ascii
    $s2 = " [-v] [--version]          Displays the pptpd version number." ascii
    $s3 = "MGR: Launching /usr/sbin/pptpctrl to handle client" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l306_ttyd {
  meta:
    extends = "ttyd"
    version = "(?P<version>[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3})\\x00"
  strings:
    $v  = /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\x00{1,16}ttyd is a tool for sharing terminal/
    $s1 = "ttyd is a tool for sharing terminal over the web" ascii
    $s2 = "ttyd/%s (libwebsockets/%s)" ascii
    $s3 = "ttyd: invalid credential, format: username:password" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l306_udns {
  meta:
    extends = "udns"
    version = "(?P<version>[0-9]{1,3}\\.[0-9]{1,3})\\x00"
  strings:
    $v  = /[0-9]{1,3}\.[0-9]{1,3}\x00{1,16}(udns_rr_a\.c|dns_parse_a4)/
    $s1 = "udns_resolver.c" ascii
    $s2 = "udns_rr_txt.c" ascii
    $s3 = "udns_rr_naptr.c" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l306_ulogd {
  meta:
    extends = "ulogd"
    version = "(?P<version>[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3})\\x00"
  strings:
    $v  = /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\x00{1,16}ulogd Version %s/
    $s1 = "ulogd Version %s (re-)starting" ascii
    $s2 = "another ulogd already running with pid %d" ascii
    $s3 = "plugin `%s' has incompatible version %s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l306_umurmur {
  meta:
    extends = "umurmur"
    version = "(?P<version>[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2})\\x00enabled\\x00disabled"
  strings:
    $v  = /[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00enabled\x00disabled/
    $s1 = "Welcome to uMurmur!" ascii
    $s2 = "uMurmur version %s ('%s'). Mumble protocol %d.%d.%d" ascii
    $s3 = "PID file is locked -- uMurmur already running?" ascii
    $s4 = "Usage: umurmurd [-d] [-r] [-h] [-p <pidfile>] [-t] [-c <conf file>] [-a <addr>] [-b <port>]" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l306_vde2 {
  meta:
    extends = "vde2"
    version = "VDE (?P<version>[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2})"
  strings:
    $v  = /VDE [0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}/
    $s1 = "Request for a version %d port, which this vde_switch doesn't support" ascii
    $s2 = "Could not set the VDE ctl directory '%s' permissions: %s" ascii
    $s3 = "/etc/vde2/vde_switch.rc" ascii
    $s4 = "mgmt fcntl - setting O_NONBLOCK %s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l306_vpcs {
  meta:
    extends = "vpcs"
    version = "(?P<version>[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3})\\x00"
  strings:
    $v  = /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\x00{1,4}\xff\xfd\x01\xff\xfb\x01/
    $s1 = "Welcome to Virtual PC Simulator, version %s" ascii
    $s2 = "VPCS is free software, distributed under the terms of the \"BSD\" licence." ascii
    $s3 = "Only %d VPCs actived" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l306_whois_mdi {
  meta:
    extends = "whois_mdi"
    version = "Md(?P<version>[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2})\\x00"
  strings:
    $v  = /Md[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $s1 = "Usage: whois [OPTION]... OBJECT..." ascii
    $s2 = "No whois server is known for this kind of object." ascii
    $s3 = "This TLD has no whois server, but you can access the whois database at" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l306_zeromq {
  meta:
    extends = "zeromq"
    version = "zeromq-(?P<version>[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2})/src"
  strings:
    $v  = /zeromq-[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\/src\/[a-z_]{1,24}\.[ch]pp/
    $s1 = "/home/buildozer/aports/main/zeromq/src/" ascii
    $s2 = "/src/curve_mechanism_base.cpp" ascii
    $s3 = "/src/ipc_listener.cpp" ascii
  condition:
    $v and 2 of ($s*)
}

