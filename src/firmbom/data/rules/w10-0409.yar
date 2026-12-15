// firmbom YARA rules, 10x10 lane 0409: wave 4: router, NAS and camera vendor SDK pieces and vendor daemons
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0409_tplink_cloud_sdk {
  meta:
    name = "tplink-cloud-sdk"
    supplier = "TP-Link"
    license = "NOASSERTION"
    origin = "proprietary"
    version = "cloud-sdk version: %s, build_time:%s[\\s\\S]{0,12}?(?P<version>[0-9]\\.[0-9]\\.[0-9]{1,2}(?:-rc[0-9]{1,3})?)"
  strings:
    $v  = /cloud-sdk version: %s, build_time:%s\x0a[\x00]{1,8}[0-9]\.[0-9]\.[0-9]{1,2}(-rc[0-9]{1,3})?/
    $s1 = "cloud api init success" ascii
    $s2 = "cloud api init error" ascii
    $s3 = "cloud-brd close ipc" ascii
    $s4 = "dispatch as daemon hellocloud request" ascii
  condition:
    $v and 2 of ($s*)
}
