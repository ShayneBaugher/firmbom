// firmbom YARA rules, lane 210: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l210_esp32_targz {
  meta:
    name = "ESP32-targz"
    license = "MIT"
    origin = "open-source"
    cpe = "tobozo:esp32-targz"
    nameless = "true"
  strings:
    $s1 = "[TGZ] Will direct-expand %s to %s" ascii
    $s2 = "[TGZ] Will expand using an intermediate file: %s" ascii
    $s3 = "[TGZ] Will expand without intermediate file" ascii
    $s4 = "Only ESP32, ESP8266 and RP2040/Pico architectures are supported" ascii
    $s5 = "gzStreamExpander() is unstable on ESP8266" ascii
    $s6 = "uzLib filesystem Updater finished!" ascii
    $s7 = "tarGzStreamExpander will unpack stream to" ascii
    $s8 = "Disabling GZIP Dictionary (heap wanted" ascii
    $s9 = "[GZ] Expanding Stream to %s" ascii
    $s10 = "Function explicely disabled by ::noDict()" ascii
  condition:
    5 of them
}

rule fb_l210_esp_dmx {
  meta:
    name = "esp_dmx"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Start code is 0x%02X and slot 1 is 0x%02X" ascii
    $s2 = "Discovery took %.01fms and found %i device(s)." ascii
    $s3 = "root_device_parameter_count must be 0 or at least %i, " ascii
    $s4 = "ESP_INTR_FLAG_IRAM flag not set, flag updated" ascii
    $s5 = "Incremented packet slots to 0x%02x" ascii
    $s6 = "Uninstalling the DMX driver." ascii
    $s7 = "Discovery completed and found %i device(s)." ascii
    $s8 = "Unable to register new identify device callback!" ascii
    $s9 = "DMX driver mutex malloc error" ascii
  condition:
    5 of them
}

rule fb_l210_esp_mail_client {
  meta:
    name = "ESP Mail Client"
    license = "MIT"
    origin = "open-source"
  strings:
    $n  = "ESP Mail Client v" ascii
    $s1 = "library or device time was not set, see examples/SMTP/Set_Time.ino for manually time setting" ascii
    $s2 = "Please set the library reference time manually using smtp.setSystemTime or imap.setSystemTime." ascii
    $s3 = "No ESMTP supported, send SMTP command, HELO" ascii
    $s4 = "send IMAP command, AUTHENTICATE PLAIN" ascii
    $s5 = "send smtp command, AUTH XOAUTH2" ascii
    $s6 = "Mailbox listening stopped" ascii
  condition:
    4 of them
}

rule fb_l210_psychicmqttclient {
  meta:
    name = "PsychicMqttClient"
    license = "MIT"
    origin = "open-source"
  strings:
    $n  = "PsychicMqttClient" ascii
    $s1 = "This library only supports boards with an ESP32 processor." ascii
    $s2 = "Subscription is a pure wildcard --> MATCH" ascii
    $s3 = "MQTT client not connected. Dropping subscription to topic %s with QoS %d" ascii
    $s4 = "Event dispatched from event loop base=%s, event_id=%d" ascii
    $s5 = "MQTT client forcefully stopped." ascii
    $s6 = "Enqueuing message to topic %s with QoS %d" ascii
  condition:
    4 of them
}

rule fb_l210_stm32duinoble {
  meta:
    name = "STM32duinoBLE"
    license = "LGPL-2.1-only"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Selected board has never been tested with this library, ensure to have a correct configuration!" ascii
    $s2 = "Unsupported board or shield selected!" ascii
    $s3 = "IPM Channel Open Completed" ascii
    $s4 = "ERROR booting WB controller" ascii
    $s5 = "ERROR: sys_evt timeout" ascii
    $s6 = "ERROR: previous ACL message not ACK" ascii
    $s7 = "Found Unique Device Number: %#06x" ascii
    $s8 = "Requested encryption stored." ascii
    $s9 = "Failed to store encryption request with handle: 0x" ascii
  condition:
    5 of them
}
rule fb_l210_yamlduino {
  meta:
    name = "YAMLDuino"
    license = "MIT"
    origin = "open-source"
  strings:
    $n  = "YAMLDuino" ascii
    $s1 = "No filesystem attached, use setFS() e.g. i18n.setFS( &LiffleFS );" ascii
    $s2 = "Malformed locale, given='%s', filtered='%s'" ascii
    $s3 = "Bad ISO-639 language code" ascii
    $s4 = "Loaded locale: %s" ascii
    $s5 = "Error while copying node, deleting document" ascii
  condition:
    3 of them
}
