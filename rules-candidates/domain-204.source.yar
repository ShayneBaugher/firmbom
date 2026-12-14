// firmbom YARA rules, lane 204: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l204_blynk {
  meta:
    name = "Blynk"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Trouble detected: http://docs.blynk.cc/#troubleshooting-" ascii
    $s2 = "Ready (ping: " ascii
    $s3 = "Packet too big: " ascii
    $s4 = "Invalid header type: " ascii
  condition:
    3 of ($s*)
}


rule fb_l204_esp32_ble_gamepad {
  meta:
    name = "ESP32-BLE-Gamepad"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "[BLEGamepad][ERROR] HID Report Descriptor is null or empty!" ascii
    $s2 = "enterPairingMode - Advertising for clients..." ascii
    $s3 = "deleteAllBonds - All bonds deleted" ascii
    $s4 = "HID Report Descriptor size: %u bytes" ascii
    $s5 = "onAuthenticationComplete - Authenticated Address: %s" ascii
  condition:
    3 of ($s*)
}

rule fb_l204_esp32_camera {
  meta:
    name = "esp32-camera"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Camera probe failed with error 0x%x" ascii
    $s2 = "Camera PID=0x%02x VER=0x%02x MIDL=0x%02x MIDH=0x%02x" ascii
    $s3 = "Detected camera not supported." ascii
    $s4 = "NO-SOI - JPEG start marker missing" ascii
    $s5 = "cam_hal: FB-SIZE: %u != %u" ascii
    $s6 = "The frame size exceeds the maximum for this sensor" ascii
  condition:
    3 of ($s*)
}

