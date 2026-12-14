// firmbom YARA rules, lane 225: Wave 2 round-1 retries: retry:Automotive: OSEK / AUTOSAR Classic RTOS , retry:EVSE: V2G EXI, HomePlug and charger firm
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l225_esp32_evse {
  meta:
    name = "esp32-evse"
    license = "GPL-3.0-only"
    origin = "open-source"
    version = "^v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /v[0-9]\.[0-9]\.[0-9]\x00{1,40}esp32-evse\x00/ ascii
    $s1 = "Cannot work in socket outlet mode, proximity pilot not available" ascii
    $s2 = "Set max charging current %dA" ascii
    $s3 = "./components/evse/src/evse.c" ascii
    $s4 = "https://dzurikmiroslav.github.io/esp32-evse/ota/stable/esp32.json" ascii
    $s5 = "ESP32 minimal EVSE" ascii
    $s6 = "esp32-evse" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l225_open_plc_utils {
  meta:
    id = "yara:fb_l225_open_plc_utils"
    extends = "open_plc_utils"
    version = "open-plc-utils-\\x00(?P<version>0\\.0\\.[0-9]+)"
  strings:
    $v  = /open-plc-utils-\x000\.0\.[0-9]+/ ascii
    $s1 = "Qualcomm Atheros, San Jose CA, USA" ascii
    $s2 = "Powerline Device Manager" ascii
    $s3 = "%s found bad NVM header version in %s module %d" ascii
    $s4 = "Have %s but want %ld thru %ld" ascii
  condition:
    $v and 2 of ($s*)
}
