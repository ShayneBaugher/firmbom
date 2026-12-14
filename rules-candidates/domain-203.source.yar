// firmbom YARA rules, lane 203: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l203_ElegantOTA {
  meta:
    name = "ElegantOTA"
    license = "AGPL-3.0-only"
    origin = "open-source"
  strings:
    $n  = "[ElegantOTA] " ascii
    $u1 = "/ota/start" ascii
    $u2 = "/ota/upload" ascii
    $m1 = "OTA Mode: Firmware" ascii
    $e1 = "Failed to write chunked data to free space" ascii
    $e2 = "Failed to start update process" ascii
    $e3 = "Update Received: " ascii
  condition:
    $n and 2 of ($u1, $u2, $m1, $e1, $e2, $e3)
}