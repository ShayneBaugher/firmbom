// firmbom YARA rules, lane 20: IoT: edge runtimes, scripting and on-device ML
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l20_berry {
  meta:
    id = "yara:fb_l20_berry"
    name = "berry"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "value '%s' does not support set super" ascii
    $s2 = "try to assign constant expressions." ascii
    $s3 = "missing iteration variable before '%s'" ascii
    $s4 = "import '%s' does not support import" ascii
    $s5 = "berry_export" ascii
  condition:
    3 of them
}


rule fb_l20_edge_impulse_sdk {
  meta:
    id = "yara:fb_l20_edge_impulse_sdk"
    name = "edge-impulse-sdk"
    license = "BSD-3-Clause-Clear"
    origin = "open-source"
  strings:
    $s1 = "Impulse maintains state. Call run_classifier_init() to reset state (e.g. if data stream is interrupted.)\x0a" ascii
    $s2 = "ERR: EIDSP_SIGNAL_C_FN_POINTER can only be used when all axes are selected for DSP blocks\x0a" ascii
    $s3 = "ERR: Would write outside feature buffer\x0a" ascii
    $s4 = "ERR: Unknown extract function, only MFCC, MFE and spectrogram supported\x0a" ascii
    $s5 = "edge-impulse-sdk/classifier/inferencing_engines/tflite_micro.h" ascii
  condition:
    3 of them
}


rule fb_l20_jerryscript {
  meta:
    id = "yara:fb_l20_jerryscript"
    name = "jerryscript"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "JERRY_SNAPSHOT_EXEC must be enabled if JERRY_PARSER is disabled!" ascii
    $s2 = "Unsupported static snapshot literal: " ascii
    $s3 = "Maximum snapshot size reached." ascii
    $s4 = "jerryscript-debugger-transport.h" ascii
  condition:
    3 of them
}

rule fb_l20_mjs {
  meta:
    id = "yara:fb_l20_mjs"
    name = "mjs"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Use ===, not ==" ascii
    $s2 = "implicit type conversion is prohibited" ascii
    $s3 = "conversion from object to string is not supported" ascii
    $s4 = "mjs_internal.h" ascii
  condition:
    3 of them
}

