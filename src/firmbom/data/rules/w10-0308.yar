// firmbom YARA rules, 10x10 lane 0308: wave 3: smart-home and low-power radio stacks (Matter, Thread, BLE, Zigbee, Z-Wave, LoRa)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0308_esphome {
  meta:
    id = "yara:fb_l0308_esphome"
    name = "esphome"
    license = "GPL-3.0"
    origin = "open-source"
    supplier = "ESPHome project"
    version = "ESPHome version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) compiled on"
  strings:
    $v  = /ESPHome version [0-9]+\.[0-9]+\.[0-9]+ compiled on/ ascii
    $s1 = "_esphomelib" ascii
    $s2 = "https://my.home-assistant.io/redirect/config_flow_start?domain=esphome" ascii
    $s3 = "See https://esphome.io/guides/faq.html#brownout-detector-was-triggered" ascii
  condition:
    $v and 2 of ($s*)
}

