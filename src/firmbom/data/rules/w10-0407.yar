// firmbom YARA rules, 10x10 lane 0407: wave 4: router, NAS and camera vendor SDK pieces and vendor daemons
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0407_realtek_poe {
  meta:
    name = "realtek-poe"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $name = "realtek-poe" ascii
    $m1 = "No response from PoE controller. Trying a reset" ascii
    $m2 = "Global Disable Pin is asserted" ascii
    $m3 = "Command %02x failed for port %d with code %d" ascii
    $m4 = "Unkown dialect '%s'" ascii
    $m5 = "Support for this option will be removed in the future" ascii
  condition:
    $name and 2 of ($m*)
}