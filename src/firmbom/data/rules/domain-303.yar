// firmbom YARA rules, lane 303: Wave 3 version depth: release versions for existing signatures (network)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l303_libslirp {
  meta:
    extends = "libslirp"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+vmstate: put_nullptr"
  strings:
    $n = "vmstate: get_nullptr expected VMS_NULLPTR_MARKER" ascii
    $f = "slirp_fmt() truncation" ascii
    $g = "g_vsnprintf() failed: %s" ascii
    $v = /[0-9]\.[0-9]\.[0-9]\x00+vmstate: put_nullptr/
  condition:
    $v and $n and ($f or $g)
}

rule fb_l303_libteam {
  meta:
    extends = "libteam"
    version = "%s (?P<version>1\\.[0-9]+)"
  strings:
    $v = /%s 1\.[0-9]+/
    $a = "Available runners: " ascii
    $f = "Failed to load config." ascii
    $n = "libteam_events" ascii
  condition:
    $v and $a and ($f or $n)
}


rule fb_l303_lynx {
  meta:
    extends = "lynx"
    version = "lynx-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)=\\."
  strings:
    $f  = "-ffile-prefix-map=/build/reproducible-path/lynx-" ascii
    $m1 = "Lynx cannot currently (e)dit remote WWW files." ascii
    $m2 = "lynx: Password required!!!" ascii
    $m3 = "Lynx Error in %s" ascii
  condition:
    $f and 1 of ($m*)
}


rule fb_l303_macchanger {
  meta:
    extends = "macchanger"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+GNU MAC changer"
  strings:
    $m1 = "Could not change MAC: interface up or insufficient permissions" ascii
    $m2 = "[ERROR] Could not read permanent MAC" ascii
    $m3 = "Written by Alvaro Lopez Ortega <alvaro@gnu.org>" ascii
    $n  = "macchanger" ascii
    $v  = /[0-9]\.[0-9]\.[0-9]\x00+GNU MAC changer %s/
  condition:
    $v and $n and 2 of ($m*)
}


rule fb_l303_minissdpd {
  meta:
    extends = "minissdpd"
    version = "(?P<version>[0-9]+\\.[0-9]+(?:\\.[0-9]+)?)\\x00+outdated device"
  strings:
    $n = "minissdpd" ascii
    $r = "bad request (st contains forbidden chars)" ascii
    $s = "Service already in the list. Updating..." ascii
    $v = /[0-9]\.[0-9]{1,2}(\.[0-9]{1,2})?\x00+outdated device/
  condition:
    $v and $r and ($s or $n)
}


rule fb_l303_ndisc6 {
  meta:
    extends = "ndisc6"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+Written by Remi Denis-Courmont"
  strings:
    $m = "ndisc6: IPv6 Neighbor/Router Discovery userland tool %s (%s)" ascii
    $c = "Copyright (C) %u-%u Remi Denis-Courmont" ascii
    $w = /[0-9]\.[0-9]\.[0-9]{1,2}\x00+Written by Remi Denis-Courmont/
  condition:
    $m and $c and $w
}


rule fb_l303_neatvnc {
  meta:
    extends = "neatvnc"
    version = "Unsupported version\\W{1,12}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $u = "Unsupported VeNCrypt version" ascii
    $g = "GnuTLS: Failed to allocate credentials: %s" ascii
    $l = "libneatvnc.so.0" ascii
    $v = /Unsupported version[\x00-\xff]{0,12}[0-9]\.[0-9]\.[0-9]/
  condition:
    $v and $l and 1 of ($u, $g)
}


rule fb_l303_netatalk {
  meta:
    extends = "netatalk"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+(afppasswd \\(Netatalk|AppleTalk support disabled)"
  strings:
    $p  = /[0-9]\.[0-9]\.[0-9]{1,2}\x00+afppasswd \(Netatalk %s\)/
    $a  = /[0-9]\.[0-9]\.[0-9]{1,2}\x00+AppleTalk support disabled/
    $u  = "Usage: afppasswd [-acfn] [-u minuid]" ascii
    $l  = "Netatalk AFP/TCP listening on %s:%d" ascii
    $n  = "netatalk" ascii
  condition:
    ($p and $u and $n) or ($a and $l and $n)
}


rule fb_l303_netdiscover {
  meta:
    extends = "netdiscover"
    version = "(?P<version>[0-9]+\\.[0-9]+)\\x00+Netdiscover %s"
  strings:
    $b = "Netdiscover %s [Active/passive ARP reconnaissance tool]" ascii
    $c = "Written by: Jaime Penalba <jpenalbae@gmail.com>" ascii
    $w = /[0-9]\.[0-9]{1,2}\x00+Netdiscover %s/
  condition:
    $b and $c and $w
}

