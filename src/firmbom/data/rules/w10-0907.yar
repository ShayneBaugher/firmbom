// firmbom YARA rules, 10x10 lane 0907: wave 9: release versions for detections that report none
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0907_qca {
  meta:
    extends = "qca"
    version = "(?P<version>\\d+\\.\\d+\\.\\d+)"
    version_strings = "$ver"
  strings:
    $ver = { 65 6D 69 74 52 65 73 70 6F 6E 73 65 52 65 61 64 79 00 [0-10] 32 2E 33 2E ?? ?? }
    $s1 = "QCA_PLUGIN_PATH" ascii
    $s2 = "QCA: KeyStoreTracker call [%s] failed." ascii
    $s3 = "com.affinix.qca.Plugin/1.0" ascii
  condition:
    $ver and 2 of ($s*)
}

rule fb_l0907_shadow {
  meta:
    extends = "shadow"
    version = "\"name\":\"shadow\",\"version\":\"1:(?P<version>\\d+\\.\\d+\\.\\d+)"
    version_strings = "$ver"
  strings:
    $ver = /"name":"shadow","version":"1:[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "can't find the shadow password file" ascii
    $s2 = "%s: the shadow password file is not present" ascii
  condition:
    $ver and 2 of ($s*)
}


rule fb_l0907_udpcast {
  meta:
    extends = "udpcast"
    version = "(?P<version>20(?:100130|120424))"
    version_strings = "$ver"
  strings:
    $ver = /20(100130|120424)\x00/ ascii
    $p1 = "udpcast: SIOCGIFCONF: " ascii
    $p2 = "http://udpcast.linux.lu/" ascii
    $s1 = "No suitable network interface found" ascii
    $s2 = "Set receiver buffer" ascii
    $s3 = "Too many rate governors" ascii
  condition:
    $ver and (any of ($p*)) and 2 of ($s*)
}

