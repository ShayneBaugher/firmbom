// firmbom YARA rules, 10x10 lane 0109: wave 1: native C libraries and daemons (Linux userspace)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0109_aggregate {
  meta:
    name = "aggregate"
    origin = "open-source"
    id = "yara:fb_l0109_aggregate"
  strings:
    $s1 = "Syntax: aggregate [-m max-length] [-o max-opt-length] [-p default-length] [-q] [-t] [-v]" ascii
    $s2 = "can't set maximum prefix length for optimisation to %d" ascii
    $s3 = "maximum prefix length permitted will be %d" ascii
    $s4 = "no optimisation for prefixes longer than %d bits" ascii
    $s5 = "[line %d] prefix %s/%d truncated to %s/%d" ascii
    $s6 = "malloc() failure during adjacency collapse" ascii
  condition:
    $s1 and 2 of ($s2, $s3, $s4, $s5, $s6)
}

rule fb_l0109_nss_mdns {
  meta:
    name = "nss-mdns"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    id = "yara:fb_l0109_nss_mdns"
  strings:
    $s1 = "RESOLVE-HOSTNAME%s %s" ascii
    $s2 = "RESOLVE-ADDRESS %s" ascii
    $s3 = "/etc/mdns.allow" ascii
    $s4 = "_nss_mdns_gethostbyname4_r" ascii
    $s5 = "libnss_mdns.so.2" ascii
  condition:
    $s5 and 2 of ($s1, $s2, $s3, $s4)
}


rule fb_l0109_pwgen {
  meta:
    name = "pwgen"
    license = "GPL-2.0-only"
    origin = "open-source"
    id = "yara:fb_l0109_pwgen"
  strings:
    $s1 = "Usage: pwgen [ OPTIONS ] [ pw_length ] [ num_pw ]" ascii
    $s2 = "Include at least one capital letter in the password" ascii
    $s3 = "Don't include ambiguous characters in the password" ascii
    $s4 = "Use sha1 hash of given file as a (not so) random generator" ascii
    $s5 = "Invalid number of passwords: %s" ascii
  condition:
    $s1 and 2 of ($s2, $s3, $s4, $s5)
}

rule fb_l0109_smstools3 {
  meta:
    extends = "smstools3"
    id = "yara:fb_l0109_smstools3"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00{1,2}Smsd v%s started"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00Smsd v%s started\./ ascii
    $s1 = "Smsd mainprocess terminated because of the fork() failure." ascii
    $s2 = "FATAL ERROR: Looks like another smsd (%i) is running. I (%i) quit now." ascii
    $s3 = "SMS received, From: %s" ascii
    $s4 = "/var/spool/sms/outgoing" ascii
    $s5 = "Support: http://smstools3.kekekasvi.com/index.php?p=support" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0109_tcpstat {
  meta:
    name = "tcpstat"
    license = "BSD-3-Clause"
    origin = "open-source"
    id = "yara:fb_l0109_tcpstat"
    version = "(?P<version>[0-9]+\\.[0-9]+)\\x00{1,2}tcpstat\\x00%s version %s"
  strings:
    $v  = /[0-9]+\.[0-9]+\x00tcpstat\x00%s version %s/ ascii
    $s1 = "tcpstat" ascii
    $s2 = "Peak Bandwidth: %.2f bps" ascii
    $s3 = "Sorry, Unknown file format" ascii
    $s4 = "Listening on %s" ascii
    $s5 = "usage: %s [-?haeFlp] [-b bps] [-B bps] [-f filter expr] [-i interface]" ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l0109_tcptraceroute {
  meta:
    name = "tcptraceroute"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "tcptraceroute_project:tcptraceroute"
    id = "yara:fb_l0109_tcptraceroute"
    version = "(?P<version>[0-9]+\\.[0-9]+beta[0-9]+)\\x00{1,2}tcptraceroute\\x00%s %s"
  strings:
    $v  = /[0-9]+\.[0-9]+beta[0-9]+\x00tcptraceroute\x00%s %s/ ascii
    $s1 = "Updates are available from http://michael.toren.net/code/tcptraceroute/" ascii
    $s2 = "Destination not reached." ascii
    $s3 = "--no-dnat-strict" ascii
    $s4 = "--track-ipid" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0109_thin_provisioning_tools {
  meta:
    name = "thin-provisioning-tools"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    id = "yara:fb_l0109_thin_provisioning_tools"
    version = "thin_delta(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)Print the differences in the mappings"
  strings:
    $v  = /thin_delta[0-9]+\.[0-9]+\.[0-9]+Print the differences in the mappings/ ascii
    $s1 = "Repair thin-provisioning metadata, and write it to different device or file" ascii
    $s2 = "Repairing metadata leaks." ascii
    $s3 = "Cleared needs_check flag" ascii
    $s4 = "Estimate the size of the metadata device needed for a given configuration." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l0109_vblade {
  meta:
    name = "vblade"
    origin = "open-source"
    id = "yara:fb_l0109_vblade"
  strings:
    $s1 = "Coraid EtherDrive vblade" ascii
    $s2 = "usage: %s [-b bufcnt] [-o offset] [-l length] [-d ] [-s] [-r] [ -m mac[,mac...] ] shelf slot netif filename" ascii
    $s3 = "Offset %lld too large for %lld-sector export" ascii
    $s4 = "0-sector file size is too small" ascii
    $s5 = "Length %llu too big - exceeds size of file!" ascii
  condition:
    $s1 and 2 of ($s2, $s3, $s4, $s5)
}

