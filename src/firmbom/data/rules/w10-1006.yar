// firmbom YARA rules, 10x10 lane 1006: wave 10: retries of unworked targets
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l1006_actix_web {
  meta:
    name = "actix-web"
    license = "MIT OR Apache-2.0"
    origin = "open-source"
    cpe = "actix:actix-web"
    version = "/actix-web-(?P<version>\\d+\\.\\d+\\.\\d+)/src/"
    id = "yara:fb_l1006_actix_web"
  strings:
    $v  = /\/actix-web-[0-9]+\.[0-9]+\.[0-9]+\/src\// ascii
    $p1 = "actix-web-service-" ascii
    $m1 = "Error that occur during reading payload: " ascii
    $m2 = "URL encoded payload is larger (" ascii
    $m3 = "Response payload stream error: " ascii
  condition:
    $v and $p1 and 1 of ($m*)
}


rule fb_l1006_scipy {
  meta:
    name = "scipy"
    license = "BSD-3-Clause"
    origin = "open-source"
    cpe = "scipy:scipy"
    version = "scipy-(?P<version>\\d+\\.\\d+\\.\\d+)/scipy/"
    id = "yara:fb_l1006_scipy"
  strings:
    $v  = /scipy-[0-9]+\.[0-9]+\.[0-9]+\/scipy\// ascii
    $p1 = "scipy.cluster._vq" ascii
    $m1 = "ndim different than 1 or 2 are not supported" ascii
    $m2 = "type other than float or double not supported" ascii
    $m3 = "in C at src/vq.c and the wrapper at src/vq_module.c" ascii
  condition:
    $v and $p1 and 1 of ($m*)
}
