// firmbom YARA rules, 10x10 lane 0302: wave 3: smart-home and low-power radio stacks (Matter, Thread, BLE, Zigbee, Z-Wave, LoRa)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0302_ruuvitag_firmware {
  meta:
    name = "ruuvitag-firmware"
    license = "BSD-3-Clause"
    origin = "open-source"
    version = "Ruuvi FW \\x00+v(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v  = /Ruuvi FW \x00{1,4}v[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Ruuvi Innovations Ltd" ascii
    $s2 = "../../../ruuvi.drivers.c/src/tasks/ruuvi_task_gatt.c" ascii
    $s3 = "ruuvi_nrf5_sdk15_communication_ble_gatt.c" ascii
    $s4 = "RuuviTag B" ascii
  condition:
    $v and 2 of ($s*)
}

