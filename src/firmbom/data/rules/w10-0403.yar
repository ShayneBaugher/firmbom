// firmbom YARA rules, 10x10 lane 0403: wave 4: router, NAS and camera vendor SDK pieces and vendor daemons
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0403_amanda {
  meta:
    name = "amanda"
    license = "LicenseRef-Amanda"
    origin = "open-source"
    cpe = "zmanda:amanda"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]\x00.{0,3}amandad-%s/
    $s1 = "invalid '%s' service as argument to amandad" ascii
    $s2 = "'amandad' must be run as user '%s' when using '%s' authentication" ascii
    $s3 = "amandad: setsockopt(SO_REUSEADDR) failed: %s" ascii
    $s4 = "ERROR %s: invalid service, add '%s' as argument to amandad" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l0403_lsyncd {
  meta:
    name = "lsyncd"
    license = "GPL-2.0-only"
    origin = "open-source"
    cpe = "lsyncd_project:lsyncd"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x04\x06[0-9]\.[0-9]\.[0-9]\x00\x04\x04now/
    $s1 = "Lsyncd status report at " ascii
    $s2 = "Version mismatch '%s' is '%s', but core is '%s'" ascii
    $s3 = "Lsyncd Lua-runner file missing after --runner " ascii
    $s4 = "internal, stack not empty in lsyncd_register( )" ascii
    $s5 = "  -runner FILE        Loads Lsyncds lua part from FILE" ascii
  condition:
    $v and 2 of ($s*)
}

