// firmbom YARA rules, lane 224: Wave 2 MCU/RTOS libraries: zephyr
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l224_percepio_tracerecorder {
  meta:
    name = "Percepio TraceRecorder"
    license = "Apache-2.0"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Recorder stopped in xTraceError(...)!" ascii
    $s2 = "Could not create TzCtrl" ascii
    $s3 = "Exceeded TRC_CFG_ENTRY_SLOTS" ascii
    $s4 = "Exceeded TRC_CFG_ENTRY_SYMBOL_MAX_LENGTH" ascii
    $s5 = "Unknown error code: 0x%08X" ascii
    $s6 = "No slots left in Stack Monitor" ascii
    $s7 = "Blocking in xTraceEnable" ascii
    $s8 = "DWT_CYCCNT not supported" ascii
    $s9 = "Exceeded ISR nesting" ascii
  condition:
    5 of ($s*)
}


rule fb_l224_zcbor {
  meta:
    name = "zcbor"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "This code needs zcbor_state_t to be at least as large as zcbor_backups_t." ascii
    $s2 = "No backups available." ascii
    $s3 = "Process backup (level %zu, flags 0x%x)" ascii
    $s4 = "Payload pointer out of date." ascii
    $s5 = "result sizes above 8 bytes not supported." ascii
    $s6 = "0-length result not supported." ascii
  condition:
    3 of them
}
