// firmbom YARA rules, lane 314: Wave 3 version depth: release versions for existing signatures (system)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l314_nawk {
  meta:
    id = "yara:fb_l314_nawk"
    extends = "nawk"
    nameless = "true"
    version = "version (?P<version>20[0-9]{6})"
    notes = "onetrue awk (original-awk); binary carries no nawk name, hence nameless"
  strings:
    $v  = /version 20[0-9]{6}/
    $s1 = "%s is an array, not a function" ascii
    $s2 = "you can't define function %s more than once" ascii
    $s3 = "out of space for symbol table at %s" ascii
    $s4 = "can't %s %s; it's a function." ascii
    $s5 = "field separator %.10s... is too long" ascii
    $s6 = "built giant record `%.30s...'" ascii
    $s7 = "'$' not permitted in awk formats" ascii
    $s8 = "out of space in nodealloc" ascii
  condition:
    $v and 5 of ($s*)
}


rule fb_l314_nmon {
  meta:
    id = "yara:fb_l314_nmon"
    extends = "nmon"
    version = "nmon (?P<version>[0-9]{2}[a-z])"
  strings:
    $v  = /nmon [0-9]{2}[a-z]/
    $s1 = "This nmon supports only %d CPU threads (Logical CPUs) and the machine appears to have %d." ascii
    $s2 = "nmon stopping as its unsafe to continue." ascii
    $s3 = "ERROR nmon: ignoring %s - too long" ascii
    $s4 = "To stop nmon type q to Quit" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l314_opkg {
  meta:
    id = "yara:fb_l314_opkg"
    extends = "openwrt_opkg"
    version = "[0-9a-f]{40} \\((?P<version>[0-9]{4}-[0-9]{2}-[0-9]{2})\\)"
    notes = "OpenWrt opkg git snapshot: banner prints the commit hash and its date"
  strings:
    $v  = /[0-9a-f]{40} \([0-9]{4}-[0-9]{2}-[0-9]{2}\)/
    $s1 = "opkg version %s" ascii
    $s2 = "opkg must have one sub-command argument" ascii
    $s3 = "%s: opkg compare_versions <v1> <op> <v2>" ascii
    $s4 = "Signature file is missing for %s. Perhaps you need to run 'opkg update'?" ascii
    $s5 = "usage: opkg [options...] sub-command [arguments...]" ascii
  condition:
    $v and 2 of ($s*)
}

