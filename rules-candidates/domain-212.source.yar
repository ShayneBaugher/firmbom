// firmbom YARA rules, lane 212: Wave 2 MCU/RTOS libraries: espidf, platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l212_eztime {
  meta:
    id = "yara:fb_l212_eztime"
    name = "ezTime"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Locked to UTC" ascii
    $s2 = "Invalid data received from NTP server" ascii
    $s3 = "timezoned.rop.nl" ascii
    $s4 = "Cache too small" ascii
    $s5 = "ezTime debug level set to " ascii
    $s6 = "Cache stale, getting fresh" ascii
  condition:
    $s3 and 2 of ($s1, $s2, $s4, $s5, $s6)
}

