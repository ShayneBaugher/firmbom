// firmbom YARA rules, lane 116: Wave 1 embedded Linux userspace: net, utils
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l116_rtty {
  meta:
    name = "rtty"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "rtty version %s" ascii
    $s2 = "rtty register timeout" ascii
    $s3 = "/var/run/rtty" ascii
    $s4 = "reconnect in %d seconds" ascii
  condition:
    2 of ($s*)
}