// firmbom YARA rules, lane 219: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l219_quickjs_ng_qjs {
  meta:
    name = "quickjs-ng"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "QuickJS-ng version %s" ascii
    $s2 = "quickjs-ng/%s" ascii
    $s3 = "QuickJS-ng - Type \".help\" for help" ascii
    $s4 = "qjs: cannot allocate JS runtime" ascii
  condition:
    2 of them
}
