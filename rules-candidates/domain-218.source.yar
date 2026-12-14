// firmbom YARA rules, lane 218: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l218_esp_insights {
  meta:
    name = "esp_insights"
    license = "Apache-2.0"
    origin = "open-source"
    cpe = "espressif:esp_insights"
  strings:
    $s1 = "Insights HTTPS host is missing" ascii
    $s2 = "diagnostics/from-node" ascii
    $s3 = "Failed to get MQTT connection parameters." ascii
    $s4 = "Failed to set Authorization header err" ascii
  condition:
    3 of them
}


rule fb_l218_esp_rainmaker {
  meta:
    name = "esp_rainmaker"
    license = "Apache-2.0"
    origin = "open-source"
    cpe = "espressif:esp_rainmaker"
  strings:
    $s1 = "Not supported in local only mode." ascii
    $s2 = "Starting user-node mapping" ascii
    $s3 = "Wi-Fi Provision the node. Usage: wifi-prov" ascii
    $s4 = "esp_rmaker_commands" ascii
    $s5 = "esp.service.rmaker-user-auth" ascii
  condition:
    3 of them
}
rule fb_l218_esp_serial_flasher {
  meta:
    name = "esp-serial-flasher"
    license = "Apache-2.0"
    origin = "open-source"
    cpe = "espressif:esp-serial-flasher"
  strings:
    $s1 = "Compressed flash write start - offset" ascii
    $s2 = "Flash erase region start - offset" ascii
    $s3 = "MD5 mismatch - expected: " ascii
    $s4 = "esp-serial-flasher" ascii
  condition:
    3 of them
}

