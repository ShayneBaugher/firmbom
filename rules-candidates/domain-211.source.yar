// firmbom YARA rules, lane 211: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l211_esp_mqtt {
  meta:
    name = "esp-mqtt"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $q1 = "MQTT5_PROPERTY_REASON_STRING %.*s" ascii
    $q2 = "MQTT5_PROPERTY_USER_PROPERTY key: %.*s" ascii
    $q3 = "mqtt5_msg_set_user_property fail" ascii
    $q4 = "MQTT5_PROPERTY_TOPIC_ALIAS %d" ascii
  condition:
    2 of them
}

rule fb_l211_iotwebconf {
  meta:
    name = "IotWebConf"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $m1 = "AP mode forced by reset pin" ascii
    $m2 = "You must change the default AP password" ascii
    $m3 = "Releasing forced AP mode" ascii
    $m4 = "AP password was not set in configuration" ascii
    $i1 = "iwcThingName" ascii
    $i2 = "iwcApPassword" ascii
    $i3 = "iwcApTimeout" ascii
    $i4 = "iwcWifiSsid" ascii
    $i5 = "iwcWifiPassword" ascii
  condition:
    5 of them
}


rule fb_l211_wifi101 {
  meta:
    name = "WiFi101"
    license = "LGPL-2.1-only"
    origin = "open-source"
  strings:
    $s1 = "wifi101-%.2X%.2X" ascii
    $s2 = "wifi_cb: M2M_WIFI_REQ_DHCP_CONF: IP is " ascii
    $s3 = "M2M_WIFI_RESP_PROVISION_INFO" ascii
  condition:
    2 of them
}

