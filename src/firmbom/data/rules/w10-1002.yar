// firmbom YARA rules, 10x10 lane 1002: wave 10: retries of unworked targets
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l1002_emontx {
  meta:
    name = "emonTx"
    license = "GPL-3.0"
    origin = "open-source"
    cpe = "openenergymonitor:emontx"
    id = "yara:fb_l1002_emontx"
  strings:
    $a = "emonTx V3.4 Discrete Sampling V" ascii
    $b = "emonTx V4 CM Continuous Monitoring V" ascii
    $c = "OpenEnergyMonitor.org" ascii
    $d = "Done. New config saved to EEPROM" ascii
    $e = "Loaded EEPROM RF config >" ascii
    $f = "No data block found - EEPROM appears to be formatted to OEM Standard but unused." ascii
  condition:
    ($a or $b) and 2 of ($c, $d, $e, $f)
}


rule fb_l1002_luv {
  meta:
    name = "luv"
    license = "Apache-2.0"
    origin = "open-source"
    cpe = "luvit:luv"
    id = "yara:fb_l1002_luv"
  strings:
    $n  = "Can't allocate luv handle" ascii
    $m1 = "Uncaught Error in thread: %s" ascii
    $m2 = "Uncaught Error in work callback: %s" ascii
    $m3 = "Error: thread arg not support type '%s' at %d" ascii
    $m4 = "Unknown file open flag '%s'" ascii
    $m5 = "Both host and port must be nil if one is nil" ascii
  condition:
    $n and 2 of ($m*)
}
