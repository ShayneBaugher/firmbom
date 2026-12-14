// firmbom YARA rules, lane 209: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l209_esp_doubleresetdetector_src {
  meta:
    name = "ESP_DoubleResetDetector"
    license = "MIT"
    origin = "open-source"
    version = "ESP_DoubleResetDetector v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = "ESP_DoubleResetDetector v" ascii
    $s1 = "Please use LittleFS or EEPROM." ascii
    $s2 = "Please use SPIFFS or EEPROM." ascii
    $s3 = "Stop doubleResetDetecting" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l209_firebaseclient_src {
  meta:
    name = "FirebaseClient"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $f1 = "invalid database URL, please use RealtimeDatabase::url to set" ascii
    $f2 = "OTA Storage was not set" ascii
    $f3 = "JWT process has not begun" ascii
    $f4 = "JWT process timed out" ascii
    $f5 = "X-Firebase-ETag: true" ascii
    $f6 = "access_token_auth: true" ascii
    $f7 = "firebaseStorageDownloadTokens" ascii
    $f8 = "precondition failed (ETag does not match)" ascii
    $f9 = "invalid database secret" ascii
  condition:
    5 of them
}


rule fb_l209_sinricpro_src {
  meta:
    name = "SinricPro"
    license = "CC-BY-SA-4.0"
    origin = "open-source"
  strings:
    $s1 = "Initialization aborted! Please check your SinricPro credentials." ascii
    $s2 = "wrong length: expected 24, got" ascii
    $s3 = "device is offline, message has been dropped" ascii
    $s4 = "YOUR CODE SENDS EXCESSIVE EVENTS" ascii
    $s5 = "_sinricpro._udp.local." ascii
    $s6 = "sinric.device.type." ascii
  condition:
    3 of them
}

