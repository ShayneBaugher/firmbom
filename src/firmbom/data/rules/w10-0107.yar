// firmbom YARA rules, 10x10 lane 0107: wave 1: native C libraries and daemons (Linux userspace)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0107_conntrackd {
  meta:
    extends = "conntrack"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    id = "yara:fb_l0107_conntrackd"
  strings:
    $v  = /[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00{1,4}Connection tracking userspace daemon v%s/
    $s1 = "conntrackd cannot start, please review your configuration" ascii
    $s2 = "can't connect: is conntrackd running? appropriate permissions?" ascii
    $s3 = "cannot use both `Stats' and `Sync' clauses in conntrackd.conf" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0107_linenoise {
  meta:
    name = "linenoise"
    license = "BSD-2-Clause"
    origin = "open-source"
    requires_version = "false"
  strings:
    $s1 = "Linenoise key codes debugging mode." ascii
    $s2 = "Press keys to see scan codes. Type 'quit' at any time to exit." ascii
    $s3 = "'%c' %02x (%d) (type quit to exit)" ascii
    $s4 = "linenoisePrintKeyCodes" ascii
  condition:
    2 of ($s1, $s2, $s3) or ($s4 and 1 of ($s1, $s2, $s3))
}

rule fb_l0107_tre {
  meta:
    name = "tre"
    license = "BSD-2-Clause"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]\x00{1,4}TRE %s \(BSD\)/
    $n  = "TRE %s (BSD)" ascii
    $s1 = "Maximum repetition in {} larger than 255" ascii
    $s2 = "Invalid contents of {}" ascii
    $s3 = "Unknown character class name" ascii
  condition:
    $v and $n and 1 of ($s*)
}

