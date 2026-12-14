// firmbom YARA rules, lane 107: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l107_enchant {
  meta:
    id = "yara:fb_l107_enchant"
    name = "enchant"
    license = "LGPL-2.1"
    origin = "open-source"
  strings:
    $s1 = "/usr/share/enchant-2" ascii
    $s2 = "enchant.ordering" ascii
    $s3 = "Error loading plugin: %s" ascii
    $s4 = "Couldn't open personal wordlist '%s'" ascii
    $s5 = "Personal Wordlist" ascii
  condition:
    3 of them
}


rule fb_l107_evemu_lib {
  meta:
    id = "yara:fb_l107_evemu"
    name = "evemu"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "# EVEMU %d.%d" ascii
    $s2 = "Warning: file format %d.%d is newer than supported version %d.%d." ascii
    $s3 = "Expected device name, but got: %s" ascii
    $s4 = "Invalid INPUT_PROP line. Parsed %d numbers, expected 8: %s" ascii
    $s5 = "evemu_get_abs_minimum" ascii
  condition:
    3 of them
}


rule fb_l107_evilwm {
  meta:
    id = "yara:fb_l107_evilwm"
    name = "evilwm"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "evilwm is a minimalist window manager for X11." ascii
    $s2 = "Usage: evilwm [OPTION]..." ascii
    $s3 = "couldn't find a font to use: try starting with -fn fontname" ascii
    $s4 = "/.evilwmrc" ascii
    $s5 = "--wholescreen       ignore monitor geometries when maximising" ascii
  condition:
    3 of them
}

rule fb_l107_faifa_lib {
  meta:
    id = "yara:fb_l107_faifa"
    name = "faifa"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Auto-lock on reset supported: %s" ascii
    $s2 = "Unsollicited update supported: %s" ascii
    $s3 = "Frame: %s (%04X), HomePlug-AV Version: %s" ascii
    $s4 = "HPAV version 1.1: %s" ascii
    $s5 = "libfaifa.so.0" ascii
  condition:
    3 of them
}

rule fb_l107_fbterm {
  meta:
    id = "yara:fb_l107_fbterm"
    name = "fbterm"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "FbTerm version (?P<version>[0-9]+\\.[0-9]+(\\.[0-9]+)?)"
  strings:
    $v  = /FbTerm version [0-9]+\.[0-9]+/ ascii
    $s1 = "Usage: fbterm [options] [--] [command [arguments]]" ascii
    $s2 = "A fast framebuffer/vesa based terminal emulator for linux" ascii
    $s3 = "# Configuration for FbTerm" ascii
    $s4 = "# run 'iconv --list' to get available encodings." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l107_libfaketime {
  meta:
    id = "yara:fb_l107_libfaketime"
    name = "libfaketime"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "libfaketime: In ft_shm_create(), shm_open failed" ascii
    $s2 = "libfaketime: In ft_shm_create(), mmap failed" ascii
    $s3 = "libfaketime: In ft_shm_create(), ftruncate failed" ascii
    $s4 = "FAKETIME_SHARED" ascii
  condition:
    3 of them
}


rule fb_l107_wfb_ng {
  meta:
    id = "yara:fb_l107_wfb_ng"
    name = "wfb-ng"
    license = "GPL-3.0-only"
    origin = "open-source"
  strings:
    $s1 = "WFB-ng home page: <http://wfb-ng.org>" ascii
    $s2 = "WFB-ng version %s" ascii
    $s3 = "Unable to read rx secret key: %s" ascii
    $s4 = "Unable to read tx public key: %s" ascii
    $s5 = "Default: bandwidth=%d, guard_interval=%s, stbc=%d, ldpc=%d, mcs_index=%d, vht_nss=%d, vht_mode=%d" ascii
  condition:
    3 of them
}
rule fb_l107_wsdd2 {
  meta:
    id = "yara:fb_l107_wsdd2"
    name = "wsdd2"
    nameless = "true"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "WSDD and LLMNR daemon" ascii
    $s2 = "-W increment WSDD debug level (%d)" ascii
    $s3 = "-L increment LLMNR debug level (%d)" ascii
    $s4 = "wsdd-mcast-v4" ascii
    $s5 = "wsdd-http-v4" ascii
    $s6 = "llmnr: connected_if: %s: %s" ascii
    $s7 = "llmnr: packet less than 13 bytes" ascii
    $s8 = "open_ep: IP_ADD_MEMBERSHIP" ascii
  condition:
    5 of them
}


rule fb_l107_xfrpc {
  meta:
    id = "yara:fb_l107_xfrpc"
    name = "xfrpc"
    license = "unknown"
    origin = "open-source"
    version = "version: (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /version: [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "start_xfrpc_local_service: unknown plugin %s" ascii
    $s2 = "Config file parse failed" ascii
    $s3 = "Failed to add user %s to sudo group" ascii
    $s4 = "Failed to set password for user %s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l107_xupnpd {
  meta:
    id = "yara:fb_l107_xupnpd"
    name = "xupnpd"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "/usr/share/xupnpd/" ascii
    $s2 = "xupnpd.lua" ascii
    $s3 = "pid file already is exist" ascii
    $s4 = "multicast source: %s:%i" ascii
  condition:
    3 of them
}

