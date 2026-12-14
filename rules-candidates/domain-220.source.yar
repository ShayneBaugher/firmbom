// firmbom YARA rules, lane 220: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l220_livekit {
  meta:
    id = "yara:fb_l220_livekit"
    name = "livekit"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n1 = "livekit_peer.pub" ascii
    $s1 = "Failed to register data stream handler for topic '%s'" ascii
    $s2 = "Out-of-order chunk for stream" ascii
    $s3 = "Stream %s closed abnormally: %s" ascii
    $s4 = "Engine already connecting, ignoring connect command" ascii
    $s5 = "Engine task did not exit in time; forcing deletion" ascii
    $s6 = "Subscribing to audio track: sid=%s" ascii
  condition:
    $n1 and 3 of ($s*)
}