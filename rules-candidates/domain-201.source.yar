// firmbom YARA rules, lane 201: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l201_asynctcp {
  meta:
    name = "AsyncTCP"
    license = "LGPL-3.0"
    origin = "open-source"
  strings:
    $n  = "AsyncTCP" ascii
    $s1 = "Failed to add async task to WDT" ascii
    $s2 = "coalescing polls, network congestion or async callbacks might be too slow!" ascii
    $s3 = "discarding poll due to queue congestion" ascii
  condition:
    2 of them
}


rule fb_l201_espasyncwebserver {
  meta:
    name = "ESPAsyncWebServer"
    license = "LGPL-3.0"
    origin = "open-source"
  strings:
    $s1 = "ESPAsyncWebServer-PING" ascii
    $s2 = "Event message queue overflow: discard message" ascii
    $s3 = "Too many messages queued: discarding new message" ascii
    $s4 = "AsyncWebSocketClient::_queueMessage: Too many messages queued" ascii
  condition:
    2 of them
}
