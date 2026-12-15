// firmbom YARA rules, 10x10 lane 0610: wave 6: industrial/OT, building, energy and automotive stacks
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0610_emonesp {
  meta:
    name = "EmonESP"
    license = "GPL-3.0-only"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\/emontx\/console\x00[0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "<title>EmonESP Terminal</title>" ascii
    $s2 = "No update, running latest firmware" ascii
    $s3 = "Emoncms error: " ascii
    $s4 = "WiFi EmonCMS Link" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0610_fluidnc {
  meta:
    name = "FluidNC"
    license = "GPL-3.0-only"
    origin = "open-source"
    version = "v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = { 46 6C 75 69 64 4E 43 00 76 [3-7] 00 }
    $u  = "https://github.com/bdring/FluidNC" ascii
    $m1 = "FW version: FluidNC " ascii
    $m2 = "Reboot FluidNC" ascii
    $m3 = "[MSG:INFO: Connecting to STA SSID:" ascii
  condition:
    $v and $u and 1 of ($m*)
}

rule fb_l0610_linuxcnc {
  meta:
    name = "LinuxCNC"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "linuxcnc-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/src"
  strings:
    $v  = /linuxcnc-[0-9]+\.[0-9]+\.[0-9]+\/src/
    $s1 = "rtapi_app: failed to accept connection from slave" ascii
    $s2 = "rtapi_shmem_new failed due to MAX_SHM" ascii
    $s3 = "module_helper is not setuid root" ascii
    $s4 = "Usage: %s insert /path/to/module.ext" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0610_opengarage {
  meta:
    name = "OpenGarage"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "opengarage-stock" ascii
    $s2 = "https://firmware.opengarage.io" ascii
    $s3 = "Firmware ONLY supports ESP8266!!!" ascii
    $s4 = "Set a device key before installing older firmware" ascii
    $s5 = "Firmware file is for a different hardware target" ascii
    $s6 = "http://maker.ifttt.com/trigger/opengarage/with/key/" ascii
  condition:
    $s1 and 2 of ($s2,$s3,$s4,$s5,$s6)
}

