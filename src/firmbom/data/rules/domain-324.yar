// firmbom YARA rules, lane 324: Wave 3 version depth: release versions for existing signatures (runtime, utility)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l324_hstr {
  meta:
    extends = "hstr"
    version = "hstr version [^0-9]{1,3}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /hstr version "[0-9]+\.[0-9]+\.[0-9]+"/
    $s1 = "Usage: hstr [option] [arg1] [arg2]..." ascii
    $s2 = "Home page: https://github.com/dvorka/hstr" ascii
    $s3 = "export HSTR_CONFIG=hicolor       # get more colors" ascii
    $s4 = "HSTR_IS_SUBSHELL" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l324_onetbb {
  meta:
    extends = "onetbb"
    version = "oneTBB: VERSION\\s+(?P<version>[0-9]+\\.[0-9]+(?:\\.[0-9]+)?)"
  strings:
    $v  = "oneTBB: VERSION" ascii
    $s1 = "oneTBB: INTERFACE VERSION" ascii
    $s2 = "oneTBB: SPECIFICATION VERSION" ascii
    $s3 = "TBB failed to initialize task scheduler TLS" ascii
    $s4 = "The constraints::numa_id value is not known to the library" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l324_pnc {
  meta:
    extends = "pnc"
    version = "\\[0m: (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x1b\[0m: [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "missing the phone number as argument" ascii
    $s2 = "too short after international dialing prefix" ascii
    $s3 = "couldn't determine the dial out sequence for" ascii
    $s4 = "finds phone number in some given TEXT, outputs one line on stdout per number found" ascii
    $s5 = "pnc.debug" ascii
  condition:
    $v and 2 of ($s*)
}