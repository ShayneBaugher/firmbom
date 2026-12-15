// firmbom YARA rules, 10x10 lane 0106: wave 1: native C libraries and daemons (Linux userspace)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0106_arping {
  meta:
    name = "arping"
    license = "GPL-2.0-only"
    origin = "open-source"
    cpe = "habets:arping"
    purl_type = "generic"
    version = "(?P<version>\\d+\\.\\d+)\\x00ARPing"
  strings:
    $v   = /[0-9]{1,2}\.[0-9]{1,3}\x00ARPing %s, by Thomas Habets/
    $b   = "Arping home page: <http://www.habets.pp.se/synscan/>" ascii
    $r   = "Development repo: http://github.com/ThomasHabets/arping" ascii
    $s1  = "arping: received response for mac ping" ascii
    $s2  = "arping: receiving packets..." ascii
    $s3  = "arping: pcap_set_immediate_mode() failed: %s" ascii
  condition:
    $v and 2 of ($b, $r, $s1, $s2, $s3)
}

