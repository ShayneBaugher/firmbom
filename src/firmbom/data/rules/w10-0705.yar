// firmbom YARA rules, 10x10 lane 0705: wave 7: camera, audio and media libraries
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0705_liblinphone {
  meta:
    id = "yara:fb_l0705_liblinphone"
    name = "liblinphone"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "linphone:liblinphone"
    version = "(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v  = /upload_ptime\x00[0-9]\.[0-9]{1,2}\.[0-9]{1,3}\x00/
    $s1 = "liblinphone version: " ascii
    $s2 = "Linphone core global state is not on. Please check if the core is started." ascii
    $s3 = "Bad contact url: %s" ascii
    $s4 = "Notify presence for list %p" ascii
  condition:
    $v and 2 of ($s*)
}


