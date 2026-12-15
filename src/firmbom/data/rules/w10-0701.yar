// firmbom YARA rules, 10x10 lane 0701: wave 7: camera, audio and media libraries
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0701_bluealsa {
  meta:
    name = "bluealsa"
    license = "MIT"
    origin = "open-source"
    version = "v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    id = "yara:fb_l0701_bluealsa"
  strings:
    $v  = /v[0-9]\.[0-9]\.[0-9]/
    $n  = "org.bluealsa.Manager1" ascii
    $s1 = "Couldn't select codec: %s: %s" ascii
    $s2 = "Unsupported transport type: %#x" ascii
    $s3 = "Invalid PCM control command: %*s" ascii
    $s4 = "Couldn't initialize bluealsa config" ascii
  condition:
    $v and $n and 2 of ($s*)
}

rule fb_l0701_libbluray {
  meta:
    name = "libbluray"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    cpe = "videolan:libbluray"
    version = "libbluray version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    id = "yara:fb_l0701_libbluray"
  strings:
    $v  = /libbluray version [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "BD-J start failed: libbluray-j2se" ascii
    $s2 = "LIBBLURAY_CP not set, searching for libbluray-j2se" ascii
    $s3 = "BD-J check: Failed to load libbluray.jar" ascii
    $s4 = "src/libbluray/bdnav/mpls_parse.c" ascii
    $s5 = "LIBBLURAY_PERSISTENT_STORAGE" ascii
  condition:
    $v and 2 of ($s*)
}

