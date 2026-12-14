// firmbom YARA rules, lane 109: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l109_glorytun {
  meta:
    id = "yara:fb_l109_glorytun"
    name = "glorytun"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n  = "glorytun" ascii
    $s1 = "couldn't setup MTU at %zu on device %s" ascii
    $s2 = "a keyfile is needed!" ascii
    $s3 = "couldn't read secret key" ascii
    $s4 = "secret key is not valid" ascii
    $s5 = "running on device %s as pid %li" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l109_gmrender_resurrect {
  meta:
    id = "yara:fb_l109_gmrender_resurrect"
    name = "gmrender-resurrect"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "http://github.com/hzeller/gmrender-resurrect" ascii
    $s2 = "/upnp/grender-64x64.png" ascii
    $s3 = "(libupnp-%s; glib-%d.%d.%d; gstreamer-%d.%d.%d)" ascii
    $s4 = "To have gmrender any useful, you need to have libupnp installed." ascii
    $s5 = "UpnpInit2(interface=%s, port=%d) Error: %s (%d). Retrying... (%ds)" ascii
    $s6 = "Ready for rendering ('%s'; uuid=%s)." ascii
  condition:
    3 of them
}


rule fb_l109_openthread_br {
  meta:
    id = "yara:fb_l109_openthread_br"
    name = "openthread-br"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "Border Agent Ephemeral Key State Changed: Active on port %d" ascii
    $s2 = "Border Agent Ephemeral Key State Changed: Inactive" ascii
    $s3 = "Failed to set Border Agent MeshCoP service base name: %s" ascii
    $s4 = "Ignoring invalid OTBR_NOTIFY_FD value: %s" ascii
    $s5 = "Failed to install the Thread ingress filter!" ascii
    $s6 = "io.openthread.BorderRouter." ascii
  condition:
    3 of them
}
rule fb_l109_oqs_provider {
  meta:
    id = "yara:fb_l109_oqs_provider"
    name = "oqs-provider"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "`load_oqs_provider` failed. Dumping OpenSSL error queue." ascii
    $s2 = "`OSSL_PROVIDER_add_builtin` failed with returned code %i" ascii
    $s3 = "`OSSL_PROVIDER_self_test` failed with returned code %i" ascii
    $s4 = "`OSSL_PROVIDER_available` returned %i, but 0 was expected" ascii
  condition:
    2 of them
}

rule fb_l109_ovpn_dco {
  meta:
    id = "yara:fb_l109_ovpn_dco"
    name = "ovpn-dco"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "OpenVPN data channel offload (ovpn-dco)" ascii
    $s2 = "ovpn: can't initialize TCP subsystem" ascii
    $s3 = "ovpn: can't register RTNL link ops" ascii
    $s4 = "ovpn: genl_register_family() failed: %d" ascii
    $s5 = "ovpn-crypto-wq-%s" ascii
    $s6 = "%s: cannot add UDP peer with no remote endpoint" ascii
  condition:
    3 of them
}
