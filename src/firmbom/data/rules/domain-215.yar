// firmbom YARA rules, lane 215: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l215_esp_ml307 {
  meta:
    name = "esp-ml307"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l215_esp_ml307"
  strings:
    $p1 = "/managed_components/78__esp-ml307/src/ml307/ml307_at_modem.cc" ascii
    $p2 = "/managed_components/78__esp-ml307/src/ec801e/ec801e_at_modem.cc" ascii
    $p3 = "./managed_components/78__esp-ml307/src/at_uart.cc" ascii
    $l1 = "I (%lu) %s: ML307 Revision: %s" ascii
    $l2 = "I (%lu) %s: ML307 IMEI: %s" ascii
    $l3 = "Unrecognized modem type: %s, use ML307 AtModem as default" ascii
  condition:
    3 of them
}


rule fb_l215_esp_sr {
  meta:
    name = "esp-sr"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l215_esp_sr"
  strings:
    $p1 = "./managed_components/espressif__esp-sr/src/model_path.c" ascii
    $f1 = "/./components/esp_audio_front_end/esp_afe_sr_2mic.c" ascii
    $a1 = "AFE Pipeline: [input] -> %s%s%s%s%s%s[output]" ascii
    $a2 = "Initialized FD AFE, detector: %s, NS: off, feed: %d, fetch: %d" ascii
    $w1 = "MC Quantized wakenet9: %s, tigger:v4, mode:%d, p:%d, (%s %s)" ascii
    $m1 = "Quantized MultiNet6:%s, name:%s, (%s %s)" ascii
    $v1 = "MC Quantized vadnet1:%s, min speech:%d ms, min noise:%d ms" ascii
  condition:
    3 of them
}
