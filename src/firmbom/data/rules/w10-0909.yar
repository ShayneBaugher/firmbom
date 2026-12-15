// firmbom YARA rules, 10x10 lane 0909: wave 9: release versions for detections that report none
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0909_mariadb_connector_odbc {
  meta:
    extends = "mariadb_connector_odbc"
    version = "\\[ma-(?P<version>\\d+\\.\\d+\\.\\d+)\\]"
    version_strings = "$ver"
  strings:
    $ver = /\[ma-[0-9]+\.[0-9]+\.[0-9]+\]/ ascii
    $m1 = "Schemas are not supported. Use CatalogName parameter instead" ascii
    $m2 = "Couldn't determine setup library" ascii
    $m3 = "Error while parsing DSN" ascii
    $n1 = "%s/maodbc.log" ascii
  condition:
    $ver and 2 of ($m*) and $n1
}
rule fb_l0909_redict {
  meta:
    extends = "redict"
    version = "(?P<version>\\d+\\.\\d+\\.\\d+)(?=17\\d{8})"
    version_strings = "$ver"
  strings:
    $ver = /[0-9]+\.[0-9]+\.[0-9]+17[0-9]{8}/ ascii
    $m1 = "Redict version=%s, bits=%d, commit=%s, modified=%d, pid=%d" ascii
    $m2 = "Redict server %s" ascii
  condition:
    $ver and 1 of ($m*)
}


rule fb_l0909_snapraid {
  meta:
    extends = "snapraid"
    version = "snapraid v(?P<version>\\d+\\.\\d+) by Andrea Mazzoleni"
    version_strings = "$ver"
  strings:
    $ver = /snapraid v[0-9]+\.[0-9]+ by Andrea Mazzoleni/ ascii
    $m1 = "From SnapRAID v9.0 the text content file is not supported anymore." ascii
    $m2 = "Use 'snapraid status' to list the bad blocks." ascii
  condition:
    $ver and 1 of ($m*)
}
