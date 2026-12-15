// firmbom YARA rules, 10x10 lane 0103: wave 1: native C libraries and daemons (Linux userspace)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0103_ckermit {
  meta:
    extends = "ckermit"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00[0-9]{8}"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]{3}\x00[0-9]{8}/
    $s1 = "C-Kermit quitting..." ascii
    $s2 = "C-Kermit BYE - Logging out..." ascii
    $s3 = "C-Kermit server done" ascii
    $s4 = "C-Kermit ready at %s%s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0103_mimalloc {
  meta:
    name = "mimalloc"
    license = "MIT"
    origin = "open-source"
    cpe = "microsoft:mimalloc"
  strings:
    $p1 = "mimalloc: error: " ascii
    $p2 = "mimalloc: warning: " ascii
    $s1 = "unable to use secure randomness" ascii
    $s2 = "failed to bind huge (1GiB) pages to numa node" ascii
  condition:
    ($p1 or $p2) and all of ($s*)
}

rule fb_l0103_polipo {
  meta:
    name = "polipo"
    license = "MIT"
    origin = "open-source"
    cpe = "polipo:polipo"
  strings:
    $s1 = "X-Polipo-Access: " ascii
    $s2 = "X-Polipo-Date: " ascii
    $s3 = "Server: Polipo" ascii
    $s4 = "Polipo status report" ascii
    $s5 = "Disable reconfiguring Polipo at runtime." ascii
    $s6 = "Polipo configuration" ascii
  condition:
    3 of ($s*)
}

