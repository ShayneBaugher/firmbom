// firmbom YARA rules, 10x10 lane 0706: wave 7: camera, audio and media libraries
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0706_belle_sip_5 {
  meta:
    extends = "belle-sip"
    version = "route_t\\x00(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00"
    version_strings = "$v"
  strings:
    $v   = /belle_sip_header_route_t\x00[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}\x00/
    $s1  = "belle-sip transaction(%p)" ascii
    $s2  = "Transaction [%p] deleted" ascii
    $s3  = "Refresher [%p] stopped." ascii
    $s4  = "Invalid transaction state." ascii
  condition:
    $v and 2 of ($s*)
}
