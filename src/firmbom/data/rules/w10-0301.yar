// firmbom YARA rules, 10x10 lane 0301: wave 3: smart-home and low-power radio stacks (Matter, Thread, BLE, Zigbee, Z-Wave, LoRa)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0301_cc_tool {
  meta:
    name = "cc-tool"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $n  = "cc-tool" ascii
    $s1 = "CC Debugger device not found" ascii
    $s2 = "Writing flash is not supported without erase" ascii
    $s3 = "Unit is still locked after erasing" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l0301_deconz {
  meta:
    name = "deconz"
    origin = "open-source"
    version = "not connected\\x00v(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v  = /Firmware: not connected\x00v[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}/
    $s1 = "/var/tmp/deconz-firmware-version" ascii
    $s2 = "dresden-elektronik" ascii
    $s3 = "Firmware: not connected" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0301_retimesh_node {
  meta:
    name = "retimesh-node"
    origin = "open-source"
    version = "RetiMesh Node\\x00[\\x00-\\xff]{0,160}v(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v  = /RetiMesh Node\x00[\x00-\xff]{0,160}v[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $s1 = "RetiMesh Node %s (%s)" ascii
    $s2 = "not a RetiMesh settings export" ascii
    $s3 = "retimesh_settings" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l0301_tled {
  meta:
    name = "tled"
    origin = "open-source"
    version = "(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v  = /[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00{8,40}tled\x00/
    $s1 = "TLED - Matter-over-Thread LED Controller" ascii
    $s2 = "TLED initialization complete. Waiting for commissioning..." ascii
    $s3 = "TLED Serial Configuration" ascii
  condition:
    $v and 1 of ($s*)
}

