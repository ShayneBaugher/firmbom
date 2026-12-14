// firmbom YARA rules, lane 113: Wave 1 embedded Linux userspace: net
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l113_mini_snmpd {
  meta:
    id = "yara:fb_l113_mini_snmpd"
    name = "mini-snmpd"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s0 = "mini-snmpd" ascii
    $s1 = "Listening on port %d/udp and %d/tcp" ascii
    $s2 = "Failed UDP request from" ascii
    $s3 = "Maximum number of %d clients reached" ascii
    $s4 = "Could not accept TCP connection" ascii
    $s5 = "Connected TCP client %s:%d" ascii
    $s6 = "TCP client %s:%d disconnected" ascii
    $s7 = "Failed TCP response to" ascii
    $s8 = "updating the MIB (full)" ascii
  condition:
    $s0 and 2 of ($s1, $s2, $s3, $s4, $s5, $s6, $s7, $s8)
}
