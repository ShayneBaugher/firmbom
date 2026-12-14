// firmbom YARA rules, lane 101: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l101_abootimg {
  meta:
    id = "yara:fb_l101_abootimg"
    name = "abootimg"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n  = "abootimg - manipulate Android Boot Images." ascii
    $s1 = "abootimg -x <bootimg> [<bootimg.cfg> [<kernel> [<ramdisk> [<secondstage>]]]]" ascii
    $s2 = "%s: no Android Magic Value" ascii
    $s3 = "%s: refuse to write on a valid partition type (%s)" ascii
    $s4 = "writing boot image config in %s" ascii
    $s5 = "Android Boot Image Info:" ascii
    $s6 = "(c) 2010-2011 Gilles Grandou" ascii
  condition:
    3 of them
}

rule fb_l101_aespipe {
  meta:
    id = "yara:fb_l101_aespipe"
    name = "aespipe"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "version (?P<version>[0-9]+\\.[0-9]+[a-z]?)  Copyright \\(c\\) 2002-20[0-9][0-9] Jari Ruusu"
    nameless = "true"
  strings:
    $v  = /version [0-9]+\.[0-9]+[a-z]?  Copyright \(c\) 2002-20[0-9][0-9] Jari Ruusu/
    $s1 = "options:  -e aes128|aes192|aes256          =  set key length" ascii
    $s2 = "-S pseed   =  set password seed" ascii
    $s3 = "Error: Password must be at least %d characters." ascii
    $s4 = "Error: Passwords are not identical" ascii
    $s5 = "Error: gpg key file decryption failed" ascii
    $s6 = "Error: Unable to detect home directory for uid %d" ascii
    $s7 = "iterate key num thousand times through AES-256" ascii
    $s8 = "file contains gpg encrypted keys" ascii
    $s9 = "Warning: Unknown key data format - using it anyway" ascii
  condition:
    $v and 5 of ($s*)
}


rule fb_l101_argus {
  meta:
    id = "yara:fb_l101_argus"
    name = "argus"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n  = "/etc/argus.conf" ascii
    $s1 = "ArgusParseResourceFile(%s) unsupported command `%s` line %d." ascii
    $s2 = "setArgusEventDataRecord, syntax error %s" ascii
    $s3 = "Error Creating Modeler: Exiting." ascii
    $s4 = "ARGUS_MONITOR_ID_INCLUDE_INF=" ascii
    $s5 = "ARGUS_FLOW_STATUS_INTERVAL=" ascii
    $s6 = "ARGUS_PACKET_CAPTURE_ON_PROTO=" ascii
    $s7 = "argus-udp://hostname[:port]" ascii
    $s8 = "Argus Version %s" ascii
  condition:
    $n and 3 of ($s*)
}


rule fb_l101_knxd {
  meta:
    id = "yara:fb_l101_knxd"
    name = "knxd"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $n  = "knxd -- a commonication stack for EIB/KNX" ascii
    $s1 = "TPUART error state x%02X" ascii
    $s2 = "TPUART state %s should not happen" ascii
    $s3 = "The 'ipt' driver, section %s, requires an 'ip-address=' option" ascii
    $s4 = "Usage: knxd configfile [main-section]" ascii
    $s5 = "knxd should not run as root" ascii
    $s6 = "could not exec knxd_args helper" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l101_lcd4linux {
  meta:
    id = "yara:fb_l101_lcd4linux"
    name = "lcd4linux"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "LCD4Linux (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+-SVN-[0-9]+)"
  strings:
    $v  = /LCD4Linux [0-9]+\.[0-9]+\.[0-9]+-SVN-[0-9]+/
    $s1 = "error in config file '%s' line %d: section '%s' is invalid" ascii
    $s2 = "lcd4linux already running as process %d" ascii
    $s3 = "Error initializing driver %s: Exit!" ascii
    $s4 = "lcd4linux.c: got signal %d" ascii
    $s5 = "Copyright (C) 2005, 2006, 2007, 2008, 2009 The LCD4Linux Team" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l101_libradcli {
  meta:
    id = "yara:fb_l101_libradcli"
    name = "libradcli"
    license = "BSD-2-Clause"
    origin = "open-source"
  strings:
    $so = "libradcli.so.5" ascii
    $s1 = "rc_send_server: received RADIUS server response neither ACCEPT nor REJECT, code=%d is invalid" ascii
    $s2 = "rc_check_reply: received invalid reply digest from RADIUS server" ascii
    $s3 = "rc_check_reply: received non-matching id in RADIUS server response" ascii
    $s4 = "rc_avpair_assign: no attribute %d in dictionary" ascii
    $s5 = "rc_send_server: no reply from RADIUS %s server %s:%u" ascii
    $s6 = "rc_send_server: cannot figure our own address" ascii
  condition:
    $so and 3 of ($s*)
}

