// firmbom YARA rules, lane 07: Boot, OTA update and trusted execution
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l07_openblt_host {
  meta:
    id = "yara:fb_l07_openblt"
    name = "openblt"
    nameless = "true"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "  -> Seed/Key file: " ascii
    $s2 = "Attempting backdoor entry (reset system if this takes too long)..." ascii
    $s3 = "Connecting to target bootloader..." ascii
    $s4 = "Detected session protocol: " ascii
    $s5 = "Detected transport layer: " ascii
    $s6 = "Finishing programming session..." ascii
    $s7 = "Loading firmware data from file..." ascii
    $s8 = "Programming %u bytes starting at 0x%08x...%s" ascii
    $s9 = "XCP_ComputeKeyFromSeed" ascii
  condition:
    5 of them
}