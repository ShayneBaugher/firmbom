// firmbom YARA rules, 10x10 lane 0606: wave 6: industrial/OT, building, energy and automotive stacks
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0606_a2ltool {
  meta:
    name = "a2ltool"
    license = "MIT"
    origin = "open-source"
    version = "a2ltool(?P<version>\\d+\\.\\d+\\.\\d+)Reads, writes and modifies A2L files"
  strings:
    $v  = /a2ltool[0-9]+\.[0-9]+\.[0-9]+Reads, writes and modifies A2L files/
    $s1 = "Merged A2l objects from" ascii
    $s2 = "contains no a2l data" ascii
    $s3 = "requires input file version 1.7.1, but the current version is" ascii
    $s4 = "The arg --elffile must be present." ascii
  condition:
    $v and 2 of ($s*)
}

