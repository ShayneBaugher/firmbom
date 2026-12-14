// firmbom YARA rules, lane 201: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l201_radiolib {
  meta:
    name = "RadioLib"
    license = "MIT"
    origin = "open-source"
    version = "Version:\\s+\\W(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /RadioLib Info\nVersion:  "[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"/
    $n  = "RadioLib Info" ascii
    $s1 = "GPIO pre-transfer timeout, is it connected?" ascii
    $s2 = "GPIO post-transfer timeout, is it connected?" ascii
    $s3 = "CC1101 not found! (%d of 10 tries) RADIOLIB_CC1101_REG_VERSION" ascii
  condition:
    2 of them
}

rule fb_l201_wifimanager {
  meta:
    name = "WiFiManager"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Config Portal Running, blocking, waiting for clients..." ascii
    $s2 = "[ERROR] WiFiManagerParameter is out of scope" ascii
    $s3 = "AutoConnect: ESP Already Connected" ascii
    $s4 = "No Credentials are Saved, skipping connect" ascii
  condition:
    3 of them
}

