// firmbom YARA rules, lane 01: Automotive: OSEK / AUTOSAR Classic RTOS and BSW
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l01_toppers_atk2 {
  meta:
    name = "toppers-atk2"
    license = "LicenseRef-TOPPERS"
    origin = "open-source"
    cpe = "toppers:atk2"
  strings:
    $b1 = "TOPPERS/ATK2-SC1 Release " ascii
    $b2 = "TOPPERS/ATK2-SC1" ascii
    $b3 = "E_OS_PROTECTION_TIMEWINDOW" ascii
  condition:
    $b1 or ($b2 and $b3)
}