// firmbom YARA rules, 10x10 lane 0105: wave 1: native C libraries and daemons (Linux userspace)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0105_nagios4 {
  meta:
    name = "nagios4"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    description = "Nagios Core monitoring daemon; version constant stored as its own string before the Nagios Core banner"
  strings:
    $v  = /[0-9]\.[0-9]{1,2}\.[0-9]{1,2}[\x00-\x1f]{1,4}Nagios Core %s/ ascii
    $s1 = "Failed to register as worker" ascii
    $s2 = "Query handler for manipulating nagios core." ascii
    $s3 = "Nagios Core control and info" ascii
    $s4 = "/var/lib/nagios4/rw/nagios.qh" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0105_nfs_ganesha {
  meta:
    name = "nfs-ganesha"
    license = "LGPL-3.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]{1,2}\\.[0-9]{1,2})"
    description = "NFS-Ganesha user-space NFS server library; release constant stored before the reread-config message"
  strings:
    $v  = /[0-9]{2}\.[0-9]{1,2}[\x00-\x1f]{1,3}Failed to reread config/ ascii
    $s1 = "%s Starting: Ganesha Version %s" ascii
    $s2 = "INVALID HANDLE: not a Ganesha handle, fhversion=%d" ascii
    $s3 = "/usr/lib/ganesha" ascii
  condition:
    $v and 2 of ($s*)
}
