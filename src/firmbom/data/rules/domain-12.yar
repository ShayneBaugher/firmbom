// firmbom YARA rules, lane 12: EVSE and energy: metering and industrial fieldbus
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l12_lib60870 {
  meta:
    name = "lib60870"
    license = "GPL-3.0-only"
    origin = "open-source"
  strings:
    $s1 = "lib60870_debug_print" ascii
    $s2 = "Lib60870_enableDebugOutput" ascii
    $s3 = "Lib60870_getLibraryVersionInfo" ascii
    $s4 = "liblib60870.so.2" ascii
    $s5 = "CS101_Master_sendInterrogationCommand" ascii
    $s6 = "SOCKET: failed to set IPv4 multicast group (errno: %i)" ascii
    $s7 = "SOCKET: failed to set IPv4 multicast TTL (errno: %i)" ascii
  condition:
    3 of them
}


rule fb_l12_libiec61850 {
  meta:
    name = "libiec61850"
    license = "GPL-3.0-only"
    origin = "open-source"
  strings:
    $s1 = "libiec61850.com" ascii
    $s2 = "/project/src/mms/iso_mms/asn1c/Integer8.c" ascii
    $s3 = "mms_client_identify.c" ascii
    $s4 = "mms_information_report.c" ascii
    $s5 = "mms_value_cache.c" ascii
  condition:
    3 of them
}
rule fb_l12_libsml {
  meta:
    name = "libsml"
    license = "GPL-3.0-only"
    origin = "open-source"
  strings:
    $s1 = "libsml: error: unrecognized sequence" ascii
    $s2 = "libsml: sml_read(): read error" ascii
    $s3 = "libsml: sml_message_parse(): crc mismatch, dropping message" ascii
    $s4 = "libsml: error: sml_transport_read(): passed buffer too small!" ascii
    $s5 = "SML file (%d SML messages, %zu bytes)" ascii
    $s6 = "libsml: NYI: %s for message type %04X" ascii
  condition:
    3 of them
}


rule fb_l12_soem {
  meta:
    name = "soem"
    license = "GPL-3.0-only"
    origin = "open-source"
  strings:
    $s1 = "libsoem.so" ascii
    $s2 = "%s EMERGENCY slave:%d error:%4.4x" ascii
    $s3 = "%s SoE slave:%d IDN:%4.4x error:%4.4x %s" ascii
    $s4 = "%s MBX slave:%d error:%4.4x %s" ascii
    $s5 = "%s PACKET slave:%d index:%4.4x.%2.2x error:%d" ascii
    $s6 = "%s SDO slave:%d index:%4.4x.%2.2x error:%8.8x %s" ascii
  condition:
    3 of them
}

