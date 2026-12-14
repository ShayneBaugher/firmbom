// firmbom YARA rules, lane 220: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l220_esp_zigbee_lib {
  meta:
    id = "yara:fb_l220_esp_zigbee_lib"
    name = "esp-zigbee-lib"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n1 = "esp_zigbee_platform_process failed" ascii
    $m1 = "Zigbee system polling failed" ascii
    $m2 = "%s dataset not found, skip" ascii
    $m3 = "Converting %s dataset failed(%d)" ascii
    $m4 = "read attr resp: malloc failed" ascii
    $m5 = "ZGP Approve Commissioning" ascii
    $m6 = "BDB TC Rejoin Done" ascii
  condition:
    $n1 and 3 of ($m*)
}
rule fb_l220_libsmb2 {
  meta:
    id = "yara:fb_l220_libsmb2"
    name = "libsmb2"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n  = /libsmb2\.so\.[0-9]/ ascii
    $m1 = "URL does not start with 'smb://'" ascii
    $m2 = "Can only use seal with SMB3" ascii
    $m3 = "Encryption required but the server negotiated dialect 0x%04x, which has no encryption" ascii
    $m4 = "Count not convert UNC:[%s] into UTF-16" ascii
    $m5 = "Failed to allocate smb2_url" ascii
    $m6 = "NTLMSSP AUTHENTICATE without a NEGOTIATE first" ascii
    $m7 = "Too many levels of symbolic links while opening %s" ascii
  condition:
    $n and 3 of ($m*)
}

