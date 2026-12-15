// firmbom YARA rules, 10x10 lane 0601: wave 6: industrial/OT, building, energy and automotive stacks
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0601_openknx_framework {
  meta:
    name = "openknx-framework"
    license = "GPL-3.0-only"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = ", stored api version: " ascii
    $s2 = "expexted DataObject api version: " ascii
    $s3 = "Basic restart requested" ascii
    $s4 = "Confirmed restart requested." ascii
    $s5 = "DataObject api changed, any data stored in flash is invalid." ascii
    $s6 = "ETS has to reprogram PA and application!" ascii
    $s7 = "TableObjects are referring to an older firmware version and are not loaded" ascii
    $s8 = "This firmware supports only ManufacturerID 0x00FA" ascii
    $s9 = "invalid parameters of Memory::removeFromList" ascii
    $s10 = "restored Tableobjects" ascii
    $s11 = "_data of TableObject not in _usedList" ascii
  condition:
    5 of ($s*)
}


rule fb_l0601_rusefi {
  meta:
    name = "rusefi"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "rusEFI master\\.(?P<version>[0-9]{4}\\.[0-9]{2}\\.[0-9]{2})\\.[A-Za-z0-9_-]{1,40}\\.[0-9]{1,10}"
  strings:
    $v  = /rusEFI master\.[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[A-Za-z0-9_-]{1,40}\.[0-9]{1,10}/ ascii
    $s1 = "rusEFI expected at least %dK of flash" ascii
    $s2 = "*** rusEFI v%d@%u now=%d" ascii
    $s3 = "https://wiki.rusefi.com/Dev-Console-Commands" ascii
    $s4 = "Wideband controller index %d has outdated protocol version" ascii
  condition:
    $v and 2 of ($s*)
}
