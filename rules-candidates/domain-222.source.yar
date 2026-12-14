// firmbom YARA rules, lane 222: Wave 2 MCU/RTOS libraries: espidf, zephyr
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l222_rc522 {
  meta:
    id = "yara:fb_l222_rc522"
    name = "esp-idf-rc522"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "rc522_polling_task" ascii
    $s2 = "Communication failure, is the MFRC522 properly connected?" ascii
    $s3 = "Buffers content missmatch" ascii
    $s4 = "Cannot destroy from event handler" ascii
    $s5 = "Unable to start (state=%d)" ascii
    $s6 = "rc522 is null" ascii
  condition:
    3 of ($s*)
}
