// firmbom YARA rules, lane 17: IoT: embedded TCP/IP and crypto libraries
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l17_libsecp256k1 {
  meta:
    id = "yara:fb_l17_libsecp256k1"
    name = "libsecp256k1"
    license = "MIT"
    origin = "open-source"
  strings:
    $n  = "libsecp256k1" ascii
    $m1 = "[libsecp256k1] illegal argument: %s" ascii
    $m2 = "[libsecp256k1] internal consistency check failed: %s" ascii
    $m3 = "Declassify flag requires running with memory checking" ascii
  condition:
    $n and 2 of ($m*)
}


rule fb_l17_libtommath {
  meta:
    id = "yara:fb_l17_libtommath"
    name = "libtommath"
    license = "Unlicense"
    origin = "open-source"
  strings:
    $n  = "libtommath" ascii
    $m1 = "Max. iterations reached" ascii
    $m2 = "Invalid error code" ascii
  condition:
    $n and 2 of ($m*)
}


rule fb_l17_s2n_tls {
  meta:
    id = "yara:fb_l17_s2n_tls"
    name = "s2n-tls"
    license = "Apache-2.0"
    origin = "open-source"
    version = "s2n-tls-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/crypto"
  strings:
    $v  = /s2n-tls-[0-9]+\.[0-9]+\.[0-9]+\/crypto/ ascii
    $n  = "libs2n.so" ascii
    $m1 = "Serialized connection is invalid" ascii
    $m2 = "Session ticket key length cannot be zero" ascii
    $m3 = "Certificate not validated" ascii
    $m4 = "Invalid Cipher Preferences version" ascii
    $m5 = "Diffie-Hellman parameter check failed" ascii
  condition:
    ($v or $n) and 2 of ($m*)
}


rule fb_l17_trezor_crypto {
  meta:
    id = "yara:fb_l17_trezor_crypto"
    name = "trezor-crypto"
    license = "MIT"
    origin = "open-source"
  strings:
    $n  = "trezorcrypto" ascii
    $s1 = "ed25519-keccak seed" ascii
    $s2 = "ed25519-sha3 seed" ascii
    $s3 = "ed25519 cardano seed" ascii
    $s4 = "secp256k1-groestl" ascii
    $s5 = "secp256k1-decred" ascii
    $s6 = "mod_ed25519_cosi_combine_signatures" ascii
    $s7 = "bip39_generate" ascii
  condition:
    $n and 3 of ($s*)
}
rule fb_l17_usrsctp {
  meta:
    id = "yara:fb_l17_usrsctp"
    name = "usrsctp"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n  = "libusrsctp" ascii
    $m1 = "Can't set IP_HDRINCL (errno = %d)." ascii
    $m2 = "Can't start SCTP/IPv4 recv thread (%d)." ascii
    $m3 = "handle_asconf: got duplicate serial number = %xh" ascii
    $m4 = "process_asconf_delete_ip: tried to delete last IP addr!" ascii
    $m5 = "Empty ASCONF received?" ascii
  condition:
    $n and 2 of ($m*)
}

