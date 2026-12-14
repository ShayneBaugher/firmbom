// firmbom YARA rules, lane 11: EVSE: V2G EXI, HomePlug and charger firmware
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l11_espurna {
  meta:
    name = "ESPurna"
    license = "GPL-3.0"
    origin = "open-source"
  strings:
    $s1 = "User-Agent: ESPurna" ascii
    $s2 = "http://espurna.io" ascii
    $s3 = "espurna/espurna/code/espurna/uart.cpp" ascii
    $s4 = "espurna/espurna/code/espurna/relay.cpp" ascii
    $s5 = "espurna/espurna/code/espurna/led.cpp" ascii
  condition:
    3 of ($s*)
}


rule fb_l11_openevse_firmware {
  meta:
    name = "openevse-firmware"
    license = "NOASSERTION"
    origin = "open-source"
    version = "v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /v[0-9]+\.[0-9]+\.[0-9]+\x00+openevse_(wifi_v1|esp32_firmware)/
    $s1 = "OpenEVSE not responding or not connected" ascii
    $s2 = "OpenEVSE WiFI %s" ascii
    $s3 = "oevse-loadsharing-v1" ascii
    $s4 = "_openevse._tcp" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l11_openmqttgateway {
  meta:
    name = "OpenMQTTGateway"
    license = "NOASSERTION"
    origin = "open-source"
    version = "OpenMQTTGateway Version: v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /OpenMQTTGateway Version: v[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "WELCOME TO OpenMQTTGateway" ascii
    $s2 = "OpenMQTTGateway URL: http://%s/" ascii
    $s3 = "OpenMQTTGateway modules: %s" ascii
    $s4 = "OpenMQTTGateway Logging" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l11_simple_evse {
  meta:
    name = "SimpleEVSE-WiFi"
    license = "NOASSERTION"
    origin = "open-source"
  strings:
    $s1 = "EVSE-WiFi-Fallback" ascii
    $s2 = "[ INFO ] EVSE-WiFi is running in Fallback AP Mode" ascii
    $s3 = "S0_EVSE-WiFi is going to reboot now" ascii
    $s4 = "got additional EVSE data successfully" ascii
    $s5 = "Firmware ONLY supports ESP8266" ascii
  condition:
    3 of ($s*)
}

rule fb_l11_smartevse {
  meta:
    name = "SmartEVSE"
    license = "MIT"
    origin = "open-source"
    version = "v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /v[0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "SmartEVSE v3" ascii
    $s2 = "SmartEVSE-v3" ascii
    $s3 = "http://smartevse-3.s3.eu-west-2.amazonaws.com" ascii
    $s4 = "/data/SmartEVSE.webp" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l11_tasmota {
  meta:
    name = "Tasmota"
    license = "GPL-3.0"
    origin = "open-source"
  strings:
    $s1 = "Tasmota %s %s by Theo Arends" ascii
    $s2 = "Add Remote Tasmota or OpenBK" ascii
    $s3 = "Welcome to the Berry Scripting console" ascii
    $s4 = "https://github.com/arendst/Tasmota" ascii
  condition:
    3 of ($s*)
}


rule fb_l11_wled {
  meta:
    name = "WLED"
    license = "EUPL-1.2"
    origin = "open-source"
  strings:
    $s1 = "Connect to WLED-AP to setup again" ascii
    $s2 = "#0001 [%04u] OK - WLED v%s" ascii
    $s3 = "WLED %s (%d)<br>" ascii
    $s4 = "UDP Sound Sync" ascii
  condition:
    3 of ($s*)
}

