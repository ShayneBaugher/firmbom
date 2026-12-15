// firmbom YARA rules, 10x10 lane 0110: wave 1: native C libraries and daemons (Linux userspace)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0110_libhavege {
  meta:
    name = "libhavege"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n  = "havege_create" ascii
    $s1 = "cpu: (%s); data: %uK (%s); inst: %uK (%s); idx: %u/%u; sz: %u/%u" ascii
    $s2 = "fills: %u, generated: %.4g %c bytes, RNDADDENTROPY: %.4g %c bytes" ascii
    $s3 = "tot tests(%s): " ascii
    $s4 = "continuous tests(%s): " ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l0110_libjwt {
  meta:
    name = "libjwt"
    license = "MPL-2.0"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "token future dated" ascii
    $s2 = "issuer mismatch" ascii
    $s3 = "subject mismatch" ascii
    $s4 = "audience mismatch" ascii
    $s5 = "grant missing" ascii
    $s6 = "grant mismatch" ascii
    $s7 = "jwt_get_grants_json" ascii
    $s8 = "jwt_add_grants_json" ascii
  condition:
    5 of ($s*)
}

rule fb_l0110_libnopoll {
  meta:
    name = "libnopoll"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n  = "nopoll_ncmp" ascii
    $s1 = "Expresion '%s' have failed at %s (%s:%d)" ascii
    $s2 = "Expresion '%s' have failed, returning: %s at %s (%s:%d)" ascii
    $s3 = "ctx && certificateFile && privateKey" ascii
  condition:
    $n and 1 of ($s*)
}


rule fb_l0110_liboath {
  meta:
    name = "liboath"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n  = "Liboath unknown error" ascii
    $s1 = "Unsupported number of OTP digits" ascii
    $s2 = "The OTP is not valid" ascii
    $s3 = "The output buffer is too small" ascii
    $s4 = "Hex string is invalid" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l0110_libpbc {
  meta:
    name = "libpbc"
    license = "LGPL-3.0-only"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "PBC assert failed: %s(): %s" ascii
    $s2 = "Polynomial ring over " ascii
    $s3 = "unsupported group size" ascii
    $s4 = "error initializing pairing" ascii
    $s5 = ", bits per coord = %d" ascii
    $s6 = "pbc_mpz_from_hash" ascii
    $s7 = "pbc_trial_divide" ascii
    $s8 = "pbc_mpz_trickle" ascii
  condition:
    5 of ($s*)
}

rule fb_l0110_libsoc {
  meta:
    name = "libsoc"
    origin = "open-source"
  strings:
    $n  = "libsoc_gpio_request" ascii
    $s1 = "GPIO already exported" ascii
    $s2 = "gpio did not export correctly" ascii
    $s3 = "invalid gpio pointer" ascii
    $s4 = "setting direction to %s" ascii
  condition:
    $n and 2 of ($s*)
}
rule fb_l0110_libuwsc {
  meta:
    name = "libuwsc"
    origin = "open-source"
    version = "libuwsc-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/src/"
  strings:
    $v  = /libuwsc-[0-9]+\.[0-9]+\.[0-9]+\/src\// ascii
    $n  = "uwsc_ssl_handshake" ascii
    $s1 = "Not support fragment" ascii
    $s2 = "ssl handshake failed" ascii
    $s3 = "libuwsc.so.3.3.5" ascii
  condition:
    $v or ($n and 1 of ($s*))
}


rule fb_l0110_mjpg_streamer {
  meta:
    name = "mjpg-streamer"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+)\\x00MJPG Streamer Version"
  strings:
    $v  = { 32 2e 30 00 4d 4a 50 47 20 53 74 72 65 61 6d 65 72 20 56 65 72 73 69 6f 6e }
    $s1 = "MJPG Streamer Version.: %s" ascii
    $s2 = "input_init() return value signals to exit" ascii
    $s3 = "/usr/lib/mjpg-streamer" ascii
    $s4 = "mjpg_streamer" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0110_sdbus_cpp {
  meta:
    name = "sdbus-cpp"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    version = "sdbus-cpp-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/src/"
  strings:
    $v  = /sdbus-cpp-[0-9]+\.[0-9]+\.[0-9]+\/src\// ascii
    $s1 = "Failed to emit InterfacesRemoved signal for all registered interfaces" ascii
    $s2 = "Failed to read from the event descriptor" ascii
    $s3 = "Connection is not a real sdbus-c++ connection" ascii
    $s4 = "org.sdbuscpp.Error" ascii
  condition:
    $v or 2 of ($s*)
}


