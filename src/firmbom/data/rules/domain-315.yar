// firmbom YARA rules, lane 315: Wave 3 version depth: release versions for existing signatures (system)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l315_pcmciautils {
  meta:
    extends = "pcmciautils"
    version = "(?P<version>[0-9]{3})\\x00pcmciautils %s"
  strings:
    $v  = { 30 31 38 00 70 63 6d 63 69 61 75 74 69 6c 73 20 25 73 0a }
    $s1 = "pcmciautils %s" ascii
    $s2 = "/sys/class/pcmcia_socket/pcmcia_socket%lu/card_insert" ascii
    $s3 = "Report errors and bugs to <linux-pcmcia@lists.infradead.org>" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l315_pcsc_cyberjack {
  meta:
    extends = "pcsc_cyberjack"
    version = "(?P<version>[0-9]\\.[0-9]{2}\\.[0-9]{1,2})\\x00\\x00PackageVersion"
  strings:
    $v  = { 33 2e 39 39 2e 35 00 00 50 61 63 6b 61 67 65 56 65 72 73 69 6f 6e }
    $s1 = "CYBERJACK: Unable to init IFD handler." ascii
    $s2 = "Device %04x [%s] ist not a known cyberJack" ascii
    $s3 = "Device is not a cyberjack" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l315_sd_tools_sysusers {
  meta:
    extends = "sd_tools"
    version = "(?P<version>0\\.[0-9]{2}\\.[0-9]{1,2})\\x00sd-tools"
  strings:
    $v  = { 30 2e 39 39 2e 30 00 73 64 2d 74 6f 6f 6c 73 00 }
    $s1 = "../src/sysusers/sysusers.c" ascii
    $s2 = "/usr/local/lib/sysusers.d" ascii
    $s3 = "sd-tools" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l315_sd_tools_tmpfiles {
  meta:
    extends = "sd_tools"
    version = "(?P<version>0\\.[0-9]{2}\\.[0-9]{1,2})\\x00sd-tools"
  strings:
    $v  = { 30 2e 39 39 2e 30 00 73 64 2d 74 6f 6f 6c 73 00 }
    $s1 = "/proc/ is not mounted, but required for successful operation of systemd-tmpfiles" ascii
    $s2 = "please update the tmpfiles.d/ drop-in file accordingly" ascii
    $s3 = "sd-tools" ascii
  condition:
    $v and 2 of ($s*)
}