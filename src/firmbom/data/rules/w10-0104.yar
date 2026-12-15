// firmbom YARA rules, 10x10 lane 0104: wave 1: native C libraries and daemons (Linux userspace)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0104_anacron {
  meta:
    name = "anacron"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "Anacron (?P<version>[0-9]+\\.[0-9]+)"
    id = "yara:fb_l0104_anacron"
  strings:
    $v  = "Anacron 2.3" ascii
    $m1 = "Job `%s' locked by another anacron - skipping" ascii
    $m2 = "Anacron 2.3 started on %04d-%02d-%02d" ascii
    $m3 = "Subject: Anacron job '" ascii
  condition:
    $v and 2 of ($m*)
}

rule fb_l0104_mawk {
  meta:
    name = "mawk"
    license = "GPL-2.0-only"
    origin = "open-source"
    id = "yara:fb_l0104_mawk"
  strings:
    $v1 = /Michael D\. Brennan[\x00-\x20]{1,8}20[0-9]{6}/ ascii
    $v2 = /20[0-9]{6}\x00[\x00-\x7f]{0,40}Copyright 20[0-9]{2}-20[0-9]{2},20[0-9]{2}, Thomas E\. Dickey/ ascii
    $m1 = "-W exec is incompatible with -f" ascii
    $m2 = "deprecated option, use -W posix" ascii
    $m3 = "Usage: mawk [Options] [Program] [file ...]" ascii
    $m4 = "vacuous option: -W" ascii
  condition:
    ($v1 or $v2) and 2 of ($m*)
}

