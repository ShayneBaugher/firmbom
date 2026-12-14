// firmbom YARA rules, lane 211: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l211_bsec {
  meta:
    name = "BSEC"
    license = "LicenseRef-Bosch-BSEC"
    origin = "open-source"
  strings:
    $s1 = "bsec_codegen_do_steps.c" ascii
    $s2 = "bsec_codegen_rtwutil.c" ascii
    $s3 = "ExpSmoothingBsec.c" ascii
    $s4 = "IaqEstimator.c" ascii
    $s5 = "bsec_codegen_get_version.c" ascii
  condition:
    3 of ($s*)
}
