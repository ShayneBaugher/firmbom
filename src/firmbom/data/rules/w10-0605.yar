// firmbom YARA rules, 10x10 lane 0605: wave 6: industrial/OT, building, energy and automotive stacks
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0605_gps_dbus {
  meta:
    name = "gps-dbus"
    license = ""
    origin = "proprietary"
    supplier = "Victron Energy"
    version = "gps-dbus/(?P<version>[0-9]+\\.[0-9]+)-r[0-9]+/git"
  strings:
    $v  = /gps-dbus\/[0-9]+\.[0-9]+-r[0-9]+\/git\/software/ ascii
    $s1 = "com.victronenergy.gps" ascii
    $s2 = "serial thread support is not compiled in" ascii
    $s3 = "could not open com-port" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l0605_mk2vsc {
  meta:
    name = "mk2vsc"
    license = ""
    origin = "proprietary"
    supplier = "Victron Energy"
    version = "mk2vsc/(?P<version>[0-9]+\\.[0-9]+)-r[0-9]+/git"
  strings:
    $v  = /mk2vsc\/[0-9]+\.[0-9]+-r[0-9]+\/git\/mk2vsc/ ascii
    $s1 = "Incompatible MK2 firmware version" ascii
    $s2 = "Timeout while checking VE.Bus configuration" ascii
    $s3 = "Allow 5 seconds for all devices to be rebooted" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l0605_vecan_mk2 {
  meta:
    name = "vecan-mk2"
    license = ""
    origin = "proprietary"
    supplier = "Victron Energy"
    version = "vecan-mk2/(?P<version>[0-9]+\\.[0-9]+)-[0-9]+/git"
  strings:
    $v  = /vecan-mk2\/[0-9]+\.[0-9]+-[0-9]+\/git\/firmware/ ascii
    $s1 = "lost incoming byte %02X" ascii
    $s2 = "all assistant vars obtained" ascii
    $s3 = "The system contains more than our limit of 28 assistants" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l0605_vedirect_interface {
  meta:
    name = "vedirect-interface"
    license = ""
    origin = "proprietary"
    supplier = "Victron Energy"
    version = "vedirect-interface/(?P<version>[0-9]+\\.[0-9]+)-r[0-9]+/git"
  strings:
    $v  = /vedirect-interface\/[0-9]+\.[0-9]+-r[0-9]+\/git\/firmware/ ascii
    $s1 = "Ready for reading but read 0 bytes. Device removed?" ascii
    $s2 = "could not open com-port" ascii
    $s3 = "type='signal',interface='com.victronenergy.BusItem',sender='%s'" ascii
  condition:
    $v and 1 of ($s*)
}

