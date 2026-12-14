// firmbom YARA rules, lane 217: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l217_esp_audio_codec {
  meta:
    name = "esp_audio_codec"
    license = "LicenseRef-Espressif-Modified-MIT"
    origin = "open-source"
  strings:
    $n  = "esp_audio_codec" ascii
    $s1 = "Overwrite codec library for" ascii
    $s2 = "Decoder missing APIs, open:%p decode:%p close:%p" ascii
    $s3 = "Encoder missing APIs, open:%p process:%p close:%p" ascii
    $s4 = "Decoder %s(0x%x) not registered" ascii
    $s5 = "Fail to open decoder, type:%s(0x%x) ret:%d" ascii
  condition:
    $n and 3 of ($s*)
}


rule fb_l217_esp_csi_gain_ctrl {
  meta:
    name = "esp_csi_gain_ctrl"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "esp_csi_gain_ctrl" ascii
    $s1 = "agc_gain(median): %u, fft_gain@median: %d" ascii
    $s2 = "invalid args to get_rx_gain" ascii
    $s3 = "/builds/esp-components/esp-csi/components/esp_csi_gain_ctrl/src/esp_csi_gain_ctrl.c" ascii
    $s4 = "esp_csi_gain_ctrl_compensate_rx_gain" ascii
  condition:
    $n and 3 of ($s*)
}

rule fb_l217_esp_peer {
  meta:
    name = "esp_peer"
    license = "LicenseRef-Espressif-Modified-MIT"
    origin = "open-source"
  strings:
    $n  = "esp_peer_get_default_impl" ascii
    $s1 = "Hold DTLS handshake datagram (%d) until DTLS starts" ascii
    $s2 = "Skip TCP TURN server %s for only support one" ascii
    $s3 = "TLS TURN transport connected (verify server identity in production)" ascii
    $s4 = "Start agent as %s" ascii
    $s5 = "Peer keepalive check fail count %d" ascii
  condition:
    $n and 3 of ($s*)
}


rule fb_l217_mesh_lite {
  meta:
    name = "mesh_lite"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Mesh-Lite commit id: %s" ascii
    $s2 = "the mesh_lite_max_level_allowed: %d" ascii
    $s3 = "[Unexpected restart]: the rtc data: temp_mesh_id" ascii
    $s4 = "Filter child nodes of the same mesh, temp_mesh_id:%d" ascii
    $s5 = "Router RSSI %d dBm below threshold %d dBm - reconnecting" ascii
  condition:
    3 of ($s*)
}

