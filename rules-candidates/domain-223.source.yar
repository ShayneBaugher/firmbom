// firmbom YARA rules, lane 223: Wave 2 MCU/RTOS libraries: zephyr
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l223_espusbhost {
  meta:
    name = "EspUsbHost"
    license = "MIT"
    origin = "open-source"
    id = "yara:fb_l223_espusbhost"
  strings:
    $n  = "EspUsbHost" ascii
    $s1 = "USB Network ready: address=%u config=%u protocol=%s" ascii
    $s2 = "CCID interface ready: address=%u iface=%u" ascii
    $s3 = "USB vendor bulk interface ready: address=%u" ascii
    $s4 = "USB Host shutdown timed out; tasks were left alive" ascii
    $s5 = "CDC ACM configured: port=%u iface=%u baud=%lu" ascii
  condition:
    $n and 3 of ($s*)
}


rule fb_l223_mcci_lmic {
  meta:
    name = "MCCI LoRaWAN LMIC"
    license = "MIT"
    origin = "open-source"
    id = "yara:fb_l223_mcci_lmic"
  strings:
    $s1 = "LMIC_DEBUG_PRINTF_FN must be defined for LMIC_X_DEBUG_LEVEL > 0." ascii
    $s2 = "Use only one of LMIC_ENABLE_long_messages or LMIC_MAX_FRAME_LENGTH" ascii
    $s3 = "You may define at most one of USE_ORIGINAL_AES and USE_IDEETRON_AES" ascii
    $s4 = "If country code is JP, then region must be AS923" ascii
    $s5 = "LMIC_MAX_FRAME_LENGTH cannot be larger than 255" ascii
    $s6 = "LMIC_REGION_au921 is deprecated, EOL at V5, use LMIC_REGION_au915" ascii
  condition:
    3 of them
}


rule fb_l223_sparkfun_bno08x {
  meta:
    name = "SparkFun BNO08x Cortex Based IMU"
    license = "MIT"
    origin = "open-source"
    id = "yara:fb_l223_sparkfun_bno08x"
  strings:
    $s1 = "BNO08x - Error decoding sensor event" ascii
    $s2 = "BNO08x Hardware reset" ascii
    $s3 = "I2C HAL write packet size: " ascii
    $s4 = "SPI HAL write packet size: " ascii
    $s5 = "Read SHTP header. " ascii
  condition:
    3 of them
}