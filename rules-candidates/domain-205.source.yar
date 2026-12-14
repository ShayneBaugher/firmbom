// firmbom YARA rules, lane 205: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l205_arduinoble {
  meta:
    id = "yara:fb_l205_arduinoble"
    name = "ArduinoBLE"
    license = "LGPL-2.1"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Please ensure your NINA firmware is version 3.0.0 or higher." ascii
    $s2 = "The initialization of the Bluetooth" ascii
    $s3 = "[Info] Unhandled dara" ascii
    $s4 = "readByGroupReq: start: 0x" ascii
    $s5 = "readByGroupReq: attrcount: " ascii
    $s6 = "No matching MAC" ascii
    $s7 = "[Info] data error" ascii
    $s8 = "data opcode: 0x" ascii
    $s9 = "Found match." ascii
  condition:
    5 of ($s*)
}
rule fb_l205_esp32_audioi2s {
  meta:
    id = "yara:fb_l205_esp32_audioi2s"
    name = "ESP32-audioI2S"
    license = "GPL-3.0"
    origin = "open-source"
    version = "Version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Version [0-9]+\.[0-9]+\.[0-9]+ {10,}/
    $s1 = "Audiofile is non progressive" ascii
    $s2 = "audiofile contains synchronized lyrics" ascii
    $s3 = "Official audio source webpage: {}" ascii
    $s4 = "Magic String 'fLaC' not found in header" ascii
    $s5 = "VORBIS COMMENT section is too long" ascii
    $s6 = "MP4-Container not supported" ascii
    $s7 = "file has no RIFF tag" ascii
    $n1 = "audioI2SVers" ascii
  condition:
    $v and $n1 and 2 of ($s*)
}

rule fb_l205_universaltelegrambot {
  meta:
    id = "yara:fb_l205_universaltelegrambot"
    name = "UniversalTelegramBot"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "[BOT]Conection error" ascii
    $s2 = "[BOT Client]Conection error" ascii
    $s3 = "[BOT]Connecting to server" ascii
    $s4 = "[BOT Client]Connecting to server" ascii
    $s5 = "Failed to parse update, the message could be too" ascii
    $s6 = "------------------------b8f610217e83e29b" ascii
    $s7 = "Response contained no 'result'" ascii
    $s8 = "Received empty string in response!" ascii
    $s9 = "Parsing error: Message too short" ascii
  condition:
    5 of ($s*)
}
