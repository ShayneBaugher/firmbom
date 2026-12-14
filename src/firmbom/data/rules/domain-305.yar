// firmbom YARA rules, lane 305: Wave 3 version depth: release versions for existing signatures (network)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l305_pmacct {
  meta:
    extends = "pmacct"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)(?:-git)?[\\x00-\\xff]{1,16}pmacct IMT plugin client"
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+(-git)?[\x00-\xff]{1,16}pmacct IMT plugin client, pmacct/
    $s2 = "IMT Plugin -- serving client" ascii
    $s3 = "variable-length primitives, ie. label, are not supported in IMT plugin" ascii
    $s4 = "WARN: [%s] 'imt_buckets' has to be > 0." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l305_rp_pppoe {
  meta:
    extends = "rp_pppoe"
    version = "filename[\\x00-\\xff]{1,12}(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v1 = /Log debugging information in filename[\x00-\xff]{1,12}[0-9]+\.[0-9]+/ ascii
    $s2 = "Roaring Penguin PPPoE Version %s" ascii
    $s3 = "RP-PPPoE: Inactivity timeout" ascii
    $s4 = "PPPoE comes with ABSOLUTELY NO WARRANTY." ascii
  condition:
    $v1 and 1 of ($s*)
}


rule fb_l305_ser2net {
  meta:
    extends = "ser2net"
    version = "version[\\x00-\\x1f]{0,4}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v1 = /version[\x00-\x1f]{0,4}[0-9]+\.[0-9]+\.[0-9]+/
    $s2 = "Could not alloc ser2net gensio selector" ascii
    $s3 = "Mixed version in yaml file" ascii
    $s4 = "ser2net startup" ascii
  condition:
    $v1 and 2 of ($s*)
}


rule fb_l305_smstools3 {
  meta:
    extends = "smstools3"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)[\\x00-\\xff]{1,6}Smsd v%s started"
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+[\x00-\xff]{1,6}Smsd v%s started\./
    $s2 = "Outgoing file checker has started." ascii
    $s3 = "Smsd mainprocess terminated abnormally" ascii
    $s4 = "Support: http://smstools3.kekekasvi.com/index.php?p=support" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l305_sngrep {
  meta:
    extends = "sngrep"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)[\\x00-\\xff]{0,40}Copyright \\(C\\) 20[0-9]{2}-20[0-9]{2} Irontec S\\.L\\."
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+[\x00-\xff]{0,40}Copyright \(C\) 20[0-9][0-9]-20[0-9][0-9] Irontec S\.L\./
    $s2 = "Couldn't open sip output file" ascii
    $s3 = "Don't display sngrep interface, just capture" ascii
  condition:
    $v and 1 of ($s*)
}

