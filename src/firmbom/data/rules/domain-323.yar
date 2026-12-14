// firmbom YARA rules, lane 323: Wave 3 version depth: release versions for existing signatures (parser, runtime)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l323_hyperscan {
  meta:
    extends = "hyperscan"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) 20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+ 20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]/ ascii
    $n  = "libhyperscan5.debug" ascii
    $s1 = "Version: %u.%u.%u Features: %s Mode: %s" ascii
    $s2 = "Pattern matches empty buffer; use HS_FLAG_ALLOWEMPTY to enable support." ascii
    $s3 = "Start of match is not currently supported for patterns which match an empty buffer." ascii
    $s4 = "Approximate matching patterns that reduce to vacuous patterns are disallowed." ascii
    $s5 = "Approximate matching is disabled." ascii
    $s6 = "UTF-8 is disallowed for approximate matching." ascii
  condition:
    $v and $n and 1 of ($s*)
}

rule fb_l323_libfastjson {
  meta:
    extends = "libfastjson"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Unknown error, invalid fjson_tokener_error value passed to fjson_tokener_error_desc()" ascii
    $s2 = "unexpected end of data" ascii
    $s3 = "nesting too deep" ascii
    $n  = "libfastjson.so.4" ascii
  condition:
    $v and $n and 2 of ($s*)
}

rule fb_l323_lpeg {
  meta:
    extends = "lpeg"
    version = "LPeg (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /LPeg [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $n  = "lpeg-pattern" ascii
    $s1 = "rule '%s' may be left recursive" ascii
    $s2 = "too many left calls in grammar" ascii
    $s3 = "empty loop in rule '%s'" ascii
    $s4 = "backtrack stack overflow (current limit is %d)" ascii
  condition:
    $n and 3 of ($s*) and ($v or $n)
}