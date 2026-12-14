// firmbom YARA rules, lane 127: Wave 1 embedded Linux userspace: benchmark, devtools, graphics
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l127_coremark {
  meta:
    name = "coremark"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l127_coremark"
  strings:
    $s1 = "6k performance run parameters for coremark." ascii
    $s2 = "2K validation run parameters for coremark." ascii
    $s3 = "Profile generation run parameters for coremark." ascii
    $s4 = "ERROR! Must execute for at least 10 secs for a valid result!" ascii
    $s5 = "CoreMark Size    : %lu" ascii
  condition:
    3 of ($s*)
}