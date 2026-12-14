// firmbom YARA rules, lane 207: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l207_firebase_esp_client {
  meta:
    name = "Firebase-ESP-Client"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "[DEBUG] Failed, Firebase authentication token is not ready." ascii
    $s2 = "[DEBUG] Failed, no Firebase Data objects assigned.\n" ascii
    $s3 = "Please set the library reference time manually using Firebase.setSystemTime" ascii
    $s4 = "Firebase authentication was not initialized" ascii
    $s5 = "X-Firebase-ETag: true\r\n" ascii
  condition:
    2 of ($s*)
}


rule fb_l207_mcp_can {
  meta:
    name = "MCP_CAN"
    license = "LGPL-3.0"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1  = "Entering Configuration Mode Failure..." ascii
    $s2  = "Enter Configuration Mode Failure..." ascii
    $s3  = "Entering Configuration Mode Successful!" ascii
    $s4  = "Entering Previous Mode Failure..." ascii
    $s5  = "Returning to Previous Mode Failure..." ascii
    $s6  = "Setting Baudrate Failure..." ascii
    $s7  = "Setting Baudrate Successful!" ascii
    $s8  = "Setting Filter Failure..." ascii
    $s9  = "Setting Filter Successful!" ascii
    $s10 = "Setting Mask Failure..." ascii
    $s11 = "Setting Mask Successful!" ascii
    $s12 = "Starting to Set Filter!" ascii
    $s13 = "Starting to Set Mask!" ascii
    $s14 = "`Setting ID Mode Failure..." ascii
  condition:
    5 of ($s*)
}

rule fb_l207_painlessmesh {
  meta:
    name = "painlessMesh"
    license = "GPL-3.0"
    origin = "open-source"
  strings:
    $n1 = "painlessMesh.h" ascii
    $s1 = "addMessage(): Message queue full -> %d , FreeMem: %d\n" ascii
    $s2 = "connectToAP(): Best AP is %u<---\n" ascii
    $s3 = "handleTimeSync(): timeSyncStatus with %u brought forward\n" ascii
    $s4 = "closingTask(): dropping %u now= %u\n" ascii
    $s5 = "writeNext(): tcp_sndbuf not enough space\n" ascii
    $s6 = "startTimeSync(): Requesting time from %u\n" ascii
    $s7 = "AP tcp server established on port %d\n" ascii
  condition:
    3 of ($s*) or ($n1 and 2 of ($s*))
}


rule fb_l207_sparkfun_ublox_gnss {
  meta:
    name = "SparkFun u-blox GNSS"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "begin: third attempt failed. Assuming success..." ascii
    $s2 = "addCfgValset16: key limit reached!" ascii
    $s3 = "begin (SPI): memory allocation failed for SPI Buffer!" ascii
    $s4 = "checkCallbacks: calling callback for GPGGA" ascii
    $s5 = "checkUbloxU2C: u-blox error, module not ready with data (7F error)" ascii
  condition:
    3 of ($s*)
}


rule fb_l207_thingspeak {
  meta:
    name = "ThingSpeak"
    license = "BSD-3-Clause"
    origin = "open-source"
    cpe = "mathworks:thingspeak"
    version = "tslib-arduino/(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /tslib-arduino\/[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Connect to default ThingSpeak: " ascii
    $s2 = "ts::writeField (channelNumber: " ascii
    $s3 = "ERROR: Didn't find Content-Length header" ascii
    $s4 = "ReadRaw abort - disconnected." ascii
    $s5 = "X-THINGSPEAKAPIKEY: " ascii
    $s6 = "api.thingspeak.com" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l207_tinywebsockets {
  meta:
    name = "TinyWebsockets"
    license = "GPL-3.0"
    origin = "open-source"
  strings:
    $s1 = "User-Agent: TinyWebsockets Client\r\n" ascii
    $s2 = "Origin: https://github.com/gilmaimon/TinyWebsockets\r\n" ascii
    $p1 = "Sec-WebSocket-Version: 13\r\n" ascii
    $p2 = "HTTP/1.1 101 Switching Protocols\r\n" ascii
    $p3 = "Sec-WebSocket-Accept: " ascii
  condition:
    ($s1 or $s2) and 1 of ($p*)
}

