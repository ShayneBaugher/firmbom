// firmbom YARA rules, lane 102: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l102_biosdevname {
  meta:
    id = "yara:fb_l102_biosdevname"
    name = "biosdevname"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "biosdevname version %s" ascii
    $s2 = "Usage:  biosdevname [options] [args]..." ascii
    $s3 = "Example:  biosdevname -i eth0" ascii
    $s4 = "when eth0 is an embedded NIC with label '1' on the chassis." ascii
  condition:
    2 of them
}
rule fb_l102_ushare {
  meta:
    id = "yara:fb_l102_ushare"
    name = "uShare"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Recheck uShare's configuration and try again !" ascii
    $s2 = "See http://ushare.geexbox.org/ for updates." ascii
    $s3 = "UPnP MediaServer listening on" ascii
    $s4 = "Sending UPnP advertisement for device ..." ascii
  condition:
    2 of them
}
