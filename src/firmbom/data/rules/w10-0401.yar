// firmbom YARA rules, 10x10 lane 0401: wave 4: router, NAS and camera vendor SDK pieces and vendor daemons
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0401_netgear_acos_service {
  meta:
    name = "netgear-acos-service"
    license = "LicenseRef-proprietary"
    origin = "proprietary"
    cpe = "netgear:acos_service"
    version = "V(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+)"
    nameless = "true"
  strings:
    $v  = /V[0-9]\.[0-9]\.[0-9]\.[0-9]{1,3}/
    $s1 = "acosNvramConfig_invmatch" ascii
    $s2 = "acosNvramConfig_setPAParam_RU2" ascii
    $s3 = "acosNat_DoConnRecovery" ascii
    $s4 = "sso_netgear_email" ascii
    $s5 = "genie_sso_error_message" ascii
    $s6 = "https://http.fw.updates1.netgear.com/sw-apps/parental-control/circle/r8000/https" ascii
    $s7 = "/bin/mknod -m 755 /dev/acos_nat_cli c 100 0" ascii
    $s8 = "Release version : %s" ascii
  condition:
    $v and 5 of ($s*)
}
