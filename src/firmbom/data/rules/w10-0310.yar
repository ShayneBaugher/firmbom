// firmbom YARA rules, 10x10 lane 0310: wave 3: smart-home and low-power radio stacks (Matter, Thread, BLE, Zigbee, Z-Wave, LoRa)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0310_adafruit_nrf52_bootloader {
  meta:
    id = "yara:fb_l0310_adafruit_nrf52_bootloader"
    name = "adafruit-nrf52-bootloader"
    license = "MIT"
    origin = "open-source"
    version = "UF2 Bootloader (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /UF2 Bootloader [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "SoftDevice: " ascii
    $s2 = "INFO_UF2TXT" ascii
    $s3 = "CURRENT UF2" ascii
    $s4 = "Adafruit Industries" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0310_rnode_firmware {
  meta:
    id = "yara:fb_l0310_rnode_firmware"
    name = "rnode-firmware"
    license = "MIT"
    origin = "open-source"
  strings:
    $n  = "BRNode %02X%02X" ascii
    $m1 = "No radio module found" ascii
    $m2 = "Invalid EEPROM configuration" ascii
    $m3 = "Invalid EEPROM checksum" ascii
    $r  = "Reticulum Manual.pdf" ascii
  condition:
    $n and 2 of ($m*) and $r
}

rule fb_l0310_wm_iot_sdk {
  meta:
    id = "yara:fb_l0310_wm_iot_sdk"
    name = "wm-iot-sdk"
    license = "Apache-2.0"
    origin = "open-source"
    version = "CONFIG_BUILD_VERSION \"(?P<version>[0-9][0-9a-z.\\-]{1,20})\""
  strings:
    $v  = /CONFIG_BUILD_VERSION "[0-9][0-9a-z.\-]{1,20}"/
    $p1 = "wm_iot_sdk_release/wm_iot_sdk/components/" ascii
    $p2 = "CONFIG_CHIP_NAME \"W800\"" ascii
    $p3 = "wm_atcmd_bleadvstart" ascii
    $p4 = "WM_ERR_ALREADY_INITED" ascii
    $p5 = "WM_ERR_NO_INITED" ascii
  condition:
    $v and 2 of ($p*)
}

