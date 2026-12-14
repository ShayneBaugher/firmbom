// firmbom YARA rules, lane 216: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l216_zboss_lib {
  meta:
    name = "ZBOSS"
    license = "LicenseRef-DSR-ZBOSS"
    origin = "open-source"
    cpe = "dsr_corporation:zboss"
    id = "yara:fb_l216_zboss"
  strings:
    $s1 = "Zigbee stack assertion failed %s:%d" ascii
    $s2 = "/builds/thread_zigbee/esp-zboss/components/zboss_stack/zboss/" ascii
    $s3 = "zboss_version_get" ascii
    $s4 = "ZigBeeAlliance09" ascii
    $s5 = "zboss_start_no_autostart" ascii
  condition:
    3 of them
}