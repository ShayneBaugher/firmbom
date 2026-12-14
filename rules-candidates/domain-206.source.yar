// firmbom YARA rules, lane 206: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l206_homespan {
  meta:
    name = "HomeSpan"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "*** HomeSpan Status ***" ascii
    $s2 = "HomeSpan Version: " ascii
    $s3 = "Checking for HomeSpan Magic Cookie" ascii
    $s4 = "Welcome to HomeSpan! This page allows" ascii
    $s5 = "HomeSpan Setup</b>" ascii
  condition:
    3 of them
}