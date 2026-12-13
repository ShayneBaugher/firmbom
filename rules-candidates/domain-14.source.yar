// firmbom YARA rules, lane 14: IoT: messaging protocols and device cloud SDKs
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l14_anjay {
  meta:
    id = "yara:fb_l14_anjay"
    name = "Anjay"
    license = "LicenseRef-AVSystem-Non-Commercial"
    origin = "open-source"
  strings:
    $s1 = "Anjay object not created, skipping" ascii
    $s2 = "Access Control not installed in this Anjay object" ascii
    $s3 = "Anjay is compiled without Bootstrap support, cannot " ascii
    $s4 = "anjay_fw_update_set_result failed" ascii
  condition:
    3 of them
}


rule fb_l14_avs_commons {
  meta:
    id = "yara:fb_l14_avs_commons"
    name = "avs_commons"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "avs_crypto global state initialization error" ascii
    $s2 = "could not initialize avs_init_once mutex" ascii
    $s3 = "avs_net global state initialization error" ascii
    $s4 = "avs_sched_wait_until_next() is not supported because avs_sched " ascii
    $s5 = "Invalid stream passed to avs_http_status_code" ascii
  condition:
    3 of them
}


rule fb_l14_azure_umqtt_c {
  meta:
    id = "yara:fb_l14_azure_umqtt_c"
    name = "azure-umqtt-c"
    license = "MIT"
    origin = "open-source"
  strings:
    $n  = "azure_umqtt_c/mqtt_client.h" ascii
    $s1 = "Error: mqtt_client_disconnect send failed" ascii
    $s2 = "Error: mqtt_client_publish send failed" ascii
    $s3 = "Error: mqtt_codec_publish failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l14_nanomq {
  meta:
    id = "yara:fb_l14_nanomq"
    name = "NanoMQ"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "NanoMQ-Instance" ascii
    $s2 = "NanoMQ-Iceoryx-Suber" ascii
    $s3 = "'nanomq start [--conf <path>]' to start a new instance." ascii
    $s4 = "nanomq_cli ddsproxy proxy --conf <config path>" ascii
  condition:
    3 of them
}


rule fb_l14_paho_mqtt_embedded_c {
  meta:
    id = "yara:fb_l14_paho_mqtt_embedded_c"
    name = "paho.mqtt.embedded-c"
    license = "EPL-1.0"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "CONNECT MQTT version %d, client id %.*s, clean session %d, keep alive %d" ascii
    $s2 = "CONNACK session present %d, rc %d" ascii
    $s3 = "SUBACK packet id %d count %d granted qos %d" ascii
    $s4 = "UNSUBSCRIBE dup %d, packet id %d count %d topic %.*s" ascii
    $s5 = "SUBSCRIBE dup %d, packet id %d count %d topic %.*s qos %d" ascii
    $s6 = "PUBLISH dup %d, QoS %d, retained %d, packet id %d, topic %.*s, payload length %d, payload %.*s" ascii
    $s7 = ", will QoS %d, will retain %d, will topic %.*s, will message %.*s" ascii
    $s8 = "Could not set SO_NOSIGPIPE for socket %d" ascii
  condition:
    5 of ($s*)
}