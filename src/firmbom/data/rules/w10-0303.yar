// firmbom YARA rules, 10x10 lane 0303: wave 3: smart-home and low-power radio stacks (Matter, Thread, BLE, Zigbee, Z-Wave, LoRa)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0303_bruce {
  meta:
    name = "bruce"
    license = "AGPL-3.0-only"
    origin = "open-source"
    version = "BRUCE \\x00{1,4}(?P<version>\\d+\\.\\d+(?:\\.\\d+)?)"
  strings:
    $v  = /BRUCE \x00{1,4}[0-9]+\.[0-9]+(\.[0-9]+)?\x00/ ascii
    $m1 = "Yell BRUCE for Password" ascii
    $m2 = "Bruce Version: " ascii
    $m3 = "Bruce v" ascii
  condition:
    $v and 1 of ($m*)
}

rule fb_l0303_espresense {
  meta:
    name = "espresense"
    license = "AGPL-3.0-only"
    origin = "open-source"
    version = "v(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $app = /v[0-9]+\.[0-9]+\.[0-9]+\x00{1,40}espresense\x00/ ascii
    $m1 = "WiFi BSSID:   %s (channel=%d rssi=%d)" ascii
    $m2 = "MQTT server %s refused: %s" ascii
    $m3 = "MQTT server changing to %s; restarting" ascii
    $m4 = "%u Reconnecting to MQTT..." ascii
    $t1 = "espresense/devices/%s/%s" ascii
    $t2 = "espresense_%06x" ascii
  condition:
    $app and 2 of ($m*, $t*)
}


rule fb_l0303_marauder {
  meta:
    name = "esp32-marauder"
    license = "MIT"
    origin = "open-source"
    version = "v(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v  = /stopscan\.\x0a\x00v[0-9]+\.[0-9]+\.[0-9]+\x00/ ascii
    $p1 = "ESP32 Marauder" ascii
    $p2 = "@MARAUDER:{\"protocol\":1,\"command\":\"sdstream\",\"status\":\"error\",\"code\":\"SD_NOT_READY\"}" ascii
    $m1 = "keep the device still for 30 seconds" ascii
    $m2 = "Keep still: %u%%" ascii
  condition:
    $v and 2 of ($p*, $m*)
}


rule fb_l0303_meshcore {
  meta:
    name = "meshcore"
    license = "MIT"
    origin = "open-source"
    version = "v(?P<version>\\d+\\.\\d+\\.\\d+)-[0-9a-f]{7}"
  strings:
    $v   = /v[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{7}/ ascii
    $u1  = "https://meshcore.io" ascii
    $u2  = "MeshCore-OTA" ascii
    $m1  = "<H2>Hi! I am a MeshCore Repeater. ID: %s</H2>" ascii
    $m2  = "OK - Advert sent" ascii
    $c1  = "flood.advert.interval" ascii
  condition:
    $v and 1 of ($u*, $m*, $c1)
}

