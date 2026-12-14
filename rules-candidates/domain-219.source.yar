// firmbom YARA rules, lane 219: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l219_esp_wireguard {
  meta:
    name = "esp_wireguard"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "invalid decoded length, len: %u, should be %u" ascii
    $s2 = "wireguard_platform_init: %s" ascii
    $s3 = "invalid allowed_ip_mask: `%s`" ascii
    $s4 = "wireguardif_remove_peer: peer_index: " ascii
  condition:
    2 of them
}
