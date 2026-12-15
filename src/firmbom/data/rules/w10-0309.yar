// firmbom YARA rules, 10x10 lane 0309: wave 3: smart-home and low-power radio stacks (Matter, Thread, BLE, Zigbee, Z-Wave, LoRa)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0309_wmbusmeters {
  meta:
    name = "wmbusmeters"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $n1 = "/etc/wmbusmeters.conf" ascii
    $n2 = "/etc/wmbusmeters.drivers.d" ascii
    $m1 = "(wmbus) received full frame." ascii
    $m2 = "(wmbus) mac NOT ok!" ascii
    $m3 = "(wmbus) parseDLL @%d %d" ascii
    $m4 = "(rtlwmbus) only text" ascii
    $m5 = "(wmbus) resetting %s" ascii
  condition:
    1 of ($n*) and 3 of ($m*)
}
