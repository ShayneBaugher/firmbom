// firmbom YARA rules, 10x10 lane 0904: wave 9: release versions for detections that report none
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0904_apr {
  meta:
    extends = "apr"
    version = "(?P<version>\\d+\\.\\d+\\.\\d+)"
    version_strings = "$ver"
  strings:
    $ver = { 61 70 72 5F 69 6E 69 74 69 61 6C 69 7A 65 00 [1-3] 31 2E ?? 2E ?? 00 }
    $s1 = "APR does not understand this error code" ascii
    $s2 = "./random/unix/apr_random.c" ascii
    $s3 = "/apr-tmp.XXXXXX" ascii
  condition:
    $ver and 2 of ($s*)
}


rule fb_l0904_slop {
  meta:
    extends = "slop"
    version = "v(?P<version>\\d+\\.\\d+)"
    version_strings = "$ver"
  strings:
    $ver = { 73 6C 6F 70 20 00 00 00 76 ?? 2E ?? 00 }
    $s1 = "slop (Select Operation) is an application that queries for a selection from the" ascii
    $s2 = "Slop encountered an error:" ascii
    $s3 = "Usage: slop [options]" ascii
  condition:
    $ver and 2 of ($s*)
}
