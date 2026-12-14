// firmbom YARA rules, lane 325: Wave 3 version depth: release versions for existing signatures (media)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l325_bluez_alsa {
  meta:
    id = "yara:fb_l325_bluez_alsa"
    extends = "bluez_alsa"
    version = "Version\\W{0,2}v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Version[\x00\x20]{1,2}v[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Lost BlueALSA D-Bus name: %s" ascii
    $s2 = "Invalid BlueALSA D-Bus service name: %s" ascii
    $s3 = "Couldn't initialize bluealsa config" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l325_mlt_lib {
  meta:
    id = "yara:fb_l325_mlt"
    extends = "mlt"
    version = "(?P<version>7\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x007\.[0-9]+\.[0-9]+\x00/ ascii
    $s1 = "tractor without a multitrack!!" ascii
    $s2 = "/usr/share/mlt-7" ascii
    $s3 = "libmlt-7.so.7" ascii
  condition:
    $v and 2 of ($s*)
}
