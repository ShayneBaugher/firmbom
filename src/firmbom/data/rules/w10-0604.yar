// firmbom YARA rules, 10x10 lane 0604: wave 6: industrial/OT, building, energy and automotive stacks
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0604_lcm {
  meta:
    name = "lcm"
    license = "LGPL-2.1"
    origin = "open-source"
    description = "LCM (Lightweight Communications and Marshalling) messaging library"
  strings:
    $s1 = "LCM: self test successful" ascii
    $s2 = "LCM: joining multicast group" ascii
    $s3 = "Initializing LCM UDPM context..." ascii
    $s4 = "lcm-proj.github.io/multicast_setup.html" ascii
    $s5 = "udpm://239.255.76.67:7667?ttl=0" ascii
  condition:
    2 of ($s*)
}


rule fb_l0604_nut_upsd {
  meta:
    extends = "nut"
    description = "Network UPS Tools upsd daemon (UPS status server)"
  strings:
    $m1 = "Fatal error: A previous upsd instance is already running!" ascii
    $m2 = "allowfrom in upsd.users is no longer used" ascii
    $m3 = "Fatal error in parseconf (upsd.conf): %s" ascii
    $m4 = "See 'man 8 upsd.conf' for more information." ascii
    $p  = "Network UPS Tools" ascii
  condition:
    $p and 2 of ($m*)
}


rule fb_l0604_odrive_firmware {
  meta:
    name = "odrive"
    license = "MIT"
    origin = "open-source"
    description = "ODrive motor controller firmware (STM32 ELF)"
  strings:
    $v1 = /ODrive [0-9]\.[0-9] CDC Interface/ ascii
    $v2 = /ODrive [0-9]\.[0-9] Native Interface/ ascii
    $m1 = "invalid motor %u" ascii
    $m2 = "encoder set to %u" ascii
    $m3 = "ODrive Robotics" ascii
    $m4 = "mechanical_brake.hpp" ascii
  condition:
    1 of ($v*) and 2 of ($m*)
}


rule fb_l0604_sbfspot {
  meta:
    name = "sbfspot"
    license = "GPL-3.0"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    description = "SBFspot: SMA Speedwire inverter reader (Linux/Windows CLI)"
  strings:
    $v  = /[0-9]\.[0-9]+\.[0-9]+\x00\x00Yet another tool to read power/ ascii
    $p  = "SBFspot V" ascii
    $m1 = "Failed to initialise Speedwire connection." ascii
    $m2 = "To overrule this behaviour, execute SBFspot -settime" ascii
    $m3 = "Try SBFspot -settime2 for an alternative method" ascii
    $m4 = "Unknown Inverter Type. Report this issue at https://github.com/SBFspot/SBFspot/issues" ascii
  condition:
    $v and $p and 2 of ($m*)
}
