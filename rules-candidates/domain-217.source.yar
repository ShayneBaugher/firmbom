// firmbom YARA rules, lane 217: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l217_avi_player {
  meta:
    name = "avi_player"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "avi_player_play_from_memory" ascii
    $s1 = "AVI Perse failed" ascii
    $s2 = "AVI player not playing" ascii
    $s3 = "AVI player deinit timeout" ascii
    $s4 = "AVI player not ready" ascii
    $s5 = "AVI Player Version: %d.%d.%d" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l217_esp_now {
  meta:
    name = "esp-now"
    license = "LicenseRef-Espressif-Modified-MIT"
    origin = "open-source"
  strings:
    $n  = "espnow_send_forward failed" ascii
    $s1 = "Create espnow event queue fail" ascii
    $s2 = "Create espnow ack queue fail" ascii
    $s3 = "ESPNOW is not initialized" ascii
    $s4 = "CONFIG_ESPNOW_SEC_REJECT_PLAINTEXT is disabled" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l217_esp_rcp_update {
  meta:
    name = "esp_rcp_update"
    license = "LicenseRef-Espressif-Modified-MIT"
    origin = "open-source"
  strings:
    $n  = "esp_rcp_update" ascii
    $s1 = "RCP firmware not found in storage" ascii
    $s2 = "Fail to open %s, will delete it and create a new one" ascii
    $s3 = "The rcp firmware downloading is finished" ascii
    $s4 = "Running RCP Version: %s" ascii
    $s5 = "Failed to find version subfile" ascii
    $s6 = "MD5 does not match. err: %d" ascii
  condition:
    $n and 3 of ($s*)
}


rule fb_l217_network_provisioning {
  meta:
    name = "network_provisioning"
    license = "LicenseRef-Espressif-Modified-MIT"
    origin = "open-source"
  strings:
    $n  = "network_prov_mgr" ascii
    $s1 = "Network provisioning manager for Wi-Fi not running" ascii
    $s2 = "Wi-Fi credentials already received by provisioning app" ascii
    $s3 = "Provisioning is already stopping" ascii
    $s4 = "Provisioning scheduled for stopping" ascii
    $s5 = "Provisioning started with service name : %s" ascii
    $s6 = "Failed to register provisioning event handler" ascii
  condition:
    $n and 3 of ($s*)
}
