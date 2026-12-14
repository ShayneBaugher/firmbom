// firmbom YARA rules, lane 19: IoT: embedded web, device management and config
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l19_easycwmp {
  meta:
    name = "easycwmp"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "/var/run/easycwmp.pid" ascii
    $s2 = "User-Agent: easycwmp" ascii
    $s3 = "easycwmpd reloaded" ascii
    $s4 = "easycwmpd stopped" ascii
    $s5 = "easycwmp.@acs[0].url=%s" ascii
    $s6 = "easycwmp.@local[0].ubus_socket=%s" ascii
    $s7 = "Unable to write the easycwmpd pid to /var/run/easycwmpd.pid" ascii
  condition:
    3 of ($s*)
}