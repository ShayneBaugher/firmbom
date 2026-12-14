// firmbom YARA rules, lane 208: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l208_emodbus {
  meta:
    name = "eModbus"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $e1 = "Gateway target not responding" ascii
    $e2 = "Request queue full" ascii
    $e3 = "Parameter out of bounds" ascii
    $e4 = "Broadcast data invalid" ascii
    $e5 = "Invalid ASCII character" ascii
    $e6 = "Server ID mismatch" ascii
    $e7 = "Function code mismatch" ascii
    $e8 = "Illegal IP or port" ascii
    $e9 = "Modbus%02XTCP" ascii
    $e10 = "Modbus%02XRTU" ascii
  condition:
    5 of them
}

rule fb_l208_picomqtt {
  meta:
    name = "PicoMQTT"
    license = "LGPL-3.0-only"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "IncomingPacket read incorrect number of bytes: " ascii
    $s2 = "Attempt to peek beyond end of IncomingPacket." ascii
    $s3 = "Attempt to read beyond end of IncomingPacket." ascii
    $s4 = "Attempt to read buf beyond end of IncomingPacket." ascii
    $s5 = "OutgoingPacket has unsent data in the buffer (pos=%u)" ascii
    $s6 = "Unsent OutgoingPacket" ascii
    $s7 = "OutgoingPacket sent incorrect number of bytes: " ascii
    $s8 = "OutgoingPacket sent called on incomplete payload" ascii
  condition:
    5 of them
}

