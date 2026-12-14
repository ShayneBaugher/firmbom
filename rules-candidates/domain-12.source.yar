// firmbom YARA rules, lane 12: EVSE and energy: metering and industrial fieldbus
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l12_4diac_forte {
  meta:
    name = "4diac-forte"
    license = "EPL-2.0"
    origin = "open-source"
  strings:
    $n1 = "Usage: forte [options]" ascii
    $s1 = "FORTE_mod: Destruct done." ascii
    $s2 = "FORTE_mod::APPINIT: Can't add SVI variable 'FORTEstart'!" ascii
    $s3 = "FORTE only supports co-simulation." ascii
    $s4 = "FORTE_BOOT_FILE=" ascii
  condition:
    3 of them
}

rule fb_l12_bacnet_stack {
  meta:
    name = "bacnet-stack"
    license = "GPL-2.0-or-later WITH GCC-exception-2.0"
    origin = "open-source"
  strings:
    $n1 = "bacnet_stack_exports.h" ascii
    $s1 = "App requires server-only features disabled! Set BACNET_SVC_SERVER=0" ascii
    $s2 = "dlt {number=%u}{name=BACnet MS/TP}" ascii
    $s3 = "BACNET_SC_OPERATIONAL_CERTIFICATE_PRIVATE_KEY_FILE" ascii
  condition:
    3 of them
}

rule fb_l12_esp_modbus {
  meta:
    name = "esp-modbus"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n1 = "esp_modbus_master.h" ascii
    $s1 = "mb stack set slave ID failure." ascii
    $s2 = "mb controller task creation error, xTaskCreate() returns (0x%x)." ascii
    $s3 = "mb stack start event set error." ascii
    $s4 = "mb table size is incorrect." ascii
    $s5 = "mb descriptor cid field is incorrect." ascii
  condition:
    3 of them
}

rule fb_l12_libmbus {
  meta:
    name = "libmbus"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "M-Bus tcp transport layer response timeout has been reached." ascii
    $s2 = "M-Bus tcp transport layer connection closed by remote host." ascii
    $s3 = "Itron CYBLE M-Bus 1.4" ascii
    $s4 = "Sensoco PulseCounter for E-Meter" ascii
    $s5 = "Problem with mbus_fixed_normalize." ascii
    $s6 = "%s: Dumping M-Bus frame [%d bytes]: " ascii
  condition:
    3 of them
}


rule fb_l12_libplctag {
  meta:
    name = "libplctag"
    license = "MPL-2.0"
    origin = "open-source"
  strings:
    $s1 = "The plctag library is in the process of shutting down!" ascii
    $s2 = "Unable to create tag tickler thread!" ascii
    $s3 = "Bad tag name format.  Tag must end with a bit identifier if one is present." ascii
    $s4 = "Expected a symbolic segment or a bit identifier at position %d in tag name %s" ascii
    $s5 = "rc_dec: Releasing reference to tag %" ascii
  condition:
    3 of them
}


rule fb_l12_opendnp3 {
  meta:
    name = "opendnp3"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n1 = "opendnp3/app/DNPTime.h" ascii
    $s1 = "Link status request - response timeout" ascii
    $s2 = "Ignoring link frame, remote is flooding" ascii
    $s3 = "SocketSession already has a master bound" ascii
    $s4 = "Received TestLinkStatus with invalid FCB" ascii
    $s5 = "Ignoring unsolicited response without UNS bit set" ascii
    $s6 = "received unsolicited confirm while waiting for solicited confirm" ascii
  condition:
    3 of them
}

rule fb_l12_opener {
  meta:
    name = "OpENer"
    license = "LicenseRef-ODVA-adapted-BSD"
    origin = "open-source"
  strings:
    $n1 = "opener_api.h" ascii
    $s1 = "Hit an Ownership conflict with timed out connection" ascii
    $s2 = "Unknown assembly instance ind AfterAssemblyDataReceived" ascii
    $s3 = "OPENER_TRACE_LEVEL was not defined setting it to OPENER_TRACE_LEVEL_ERROR" ascii
  condition:
    3 of them
}


rule fb_l12_profinet_pnet {
  meta:
    name = "p-net"
    license = "GPL-3.0-only"
    origin = "open-source"
  strings:
    $s1 = "p-net_bg_worker" ascii
    $s2 = "LLDP(%d): Port %d, receive timeout expired" ascii
    $s3 = "Port description can't be larger than 255 bytes plus termination" ascii
    $s4 = "Port description should be at least as large as interface name" ascii
    $s5 = "There must be at least 2 CR per AR. Increase PNET_MAX_CR." ascii
  condition:
    3 of them
}

rule fb_l12_pysunspec {
  meta:
    name = "pysunspec"
    license = "MIT"
    origin = "open-source"
  strings:
    $n1 = "pySunSpec Documentation" ascii
    $s1 = "Device responded - not SunSpec register map" ascii
    $s2 = "Unable to resolve scale factor point %s for point %s in model %s" ascii
    $s3 = "Unknown model type - id: %s" ascii
    $s4 = "Map file required for mapped device" ascii
    $s5 = "Scanning model %s" ascii
  condition:
    3 of them
}
rule fb_l12_soes {
  meta:
    name = "soes"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Slave stack init started" ascii
    $s2 = "DIG_process watchdog expired" ascii
    $s3 = "Failed FOE_fwrite ncopied" ascii
    $s4 = "Unexpected frame offset %" ascii
    $s5 = "Size of data exceed available buffer size" ascii
    $s6 = "SOES" ascii
  condition:
    3 of them
}


rule fb_l12_tahu {
  meta:
    name = "tahu"
    license = "EPL-2.0"
    origin = "open-source"
  strings:
    $n1 = "tahu.pb.h" ascii
    $s1 = "org_eclipse_tahu_protobuf_Payload_Metric" ascii
    $s2 = "org_eclipse_tahu_protobuf_Payload_MetaData" ascii
    $s3 = "add_metadata_to_metric" ascii
    $s4 = "realloc failed in add_metric_to_payload" ascii
    $s5 = "strdup name failed in add_simple_metric" ascii
    $s6 = "Unhandled datatype(%u) in set_metric_value" ascii
  condition:
    3 of them
}

rule fb_l12_vzlogger {
  meta:
    name = "vzlogger"
    license = "GPL-3.0-only"
    origin = "open-source"
  strings:
    $n1 = "/etc/vzlogger.conf" ascii
    $s1 = "MeterExec::open: MeterExec protocol cannot be run with root privileges!" ascii
    $s2 = "Too much data for obis_code (byte=0x%X)" ascii
    $s3 = "Config parameter 'recognizer' missing!" ascii
    $s4 = "sml_transport_read returned len=%d after reopen" ascii
    $s5 = "Parsed reading (OBIS code=%s, value=%s, unit=%s)" ascii
  condition:
    3 of them
}

