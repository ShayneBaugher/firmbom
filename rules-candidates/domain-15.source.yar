// firmbom YARA rules, lane 15: IoT: wireless stacks (Thread, Matter, BLE, LoRa, Zigbee)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l15_lora_packet_forwarder {
  meta:
    id = "yara:fb_l15_lora_packet_forwarder"
    name = "lora-packet-forwarder"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "*** Beacon Packet Forwarder for Lora Gateway ***" ascii
    $s2 = "--- Beacon queued (count_us=%u, freq_hz=%u) - payload: ---" ascii
    $s3 = "INFO: Exiting packet forwarder program" ascii
    $s4 = "ERROR: [main] impossible to create Timer Sync thread" ascii
    $s5 = "ERROR: [up] failed to open socket to any of server %s addresses (port %s)" ascii
  condition:
    3 of ($s*)
}
