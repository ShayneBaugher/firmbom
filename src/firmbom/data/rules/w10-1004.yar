// firmbom YARA rules, 10x10 lane 1004: wave 10: retries of unworked targets
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l1004_candlelight {
  meta:
    name = "candleLight"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "candleLight USB to CAN adapter" ascii
    $s2 = "candleLight firmware upgrade interface" ascii
    $s3 = "gs_usb interface" ascii
    $f = /fw_[0-9a-f]{7}_20[0-9]{2}-[0-9]{2}-[0-9]{2}/ ascii
  condition:
    $s1 and $s2 and ($s3 or $f)
}


rule fb_l1004_libuavcan {
  meta:
    name = "libuavcan"
    license = "MIT"
    origin = "open-source"
  strings:
    $p1 = "libuavcan/libuavcan_drivers/stm32" ascii
    $p2 = "uc_stm32_can.cpp" ascii
    $d1 = "uavcan.protocol.dynamic_node_id.Allocation" ascii
    $d2 = "uavcan.protocol.file.BeginFirmwareUpdate" ascii
    $d3 = "uavcan.protocol.GetTransportStats" ascii
    $d4 = "uavcan.protocol.enumeration.Begin" ascii
  condition:
    $p1 and $p2 and 2 of ($d*)
}
