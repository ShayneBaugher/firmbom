// firmbom YARA rules, 10x10 lane 0304: wave 3: smart-home and low-power radio stacks (Matter, Thread, BLE, Zigbee, Z-Wave, LoRa)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0304_ahoy {
  meta:
    name = "ahoy"
    license = "CC-BY-NC-SA-4.0"
    origin = "open-source"
  strings:
    $n1 = "Welcome to AHOY!" ascii
    $n2 = "reboot AhoyDTU to apply all your configuration changes" ascii
    $n3 = "Ahoy Factory Reset" ascii
    $n4 = "ctrl/restart_ahoy" ascii
    $n5 = "_ahoy_setup.json" ascii
    $n6 = "network/AhoyEthernetSpi.h" ascii
    $n7 = "ahoydtu.de" ascii
    $n8 = "AhoyEthernetSpi::begin" ascii
  condition:
    3 of ($n*)
}
