// firmbom YARA rules, 10x10 lane 0307: wave 3: smart-home and low-power radio stacks (Matter, Thread, BLE, Zigbee, Z-Wave, LoRa)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0307_ot_br_posix {
  meta:
    name = "ot-br-posix"
    license = "BSD-3-Clause"
    origin = "open-source"
    version = "openthread-br-(?P<version>\\d+\\.\\d+\\.\\d+)~"
  strings:
    $v  = /openthread-br-[0-9]{4}\.[0-9]{2}\.[0-9]{2}~[0-9a-f]{6,12}\// ascii
    $s1 = "Thread Border Router started on AIL %s." ascii
    $s2 = "Failed to publish/update host %s for mdnssd error: %s!" ascii
    $s3 = "Failed to retrieve Border Agent ID: %s" ascii
    $s4 = "Failed to parse REST listen address %s, listening on any address." ascii
    $s5 = "Failed to communicate with RCP - no response from RCP during initialization" ascii
    $s6 = "Failed to generate random /48 BR ULA prefix" ascii
    $n  = "openthread-br-" ascii
    $px = "posix/platform/radio.cpp" ascii
  condition:
    $v and $n and $px and 2 of ($s*)
}

