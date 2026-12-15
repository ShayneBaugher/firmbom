// firmbom YARA rules, 10x10 lane 0910: wave 9: release versions for detections that report none
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0910_gnome_disk_utility {
  meta:
    extends = "gnome_disk_utility"
    version = "(?P<version>[0-9]+\\.[0-9]+)"
    version_strings = "$ver"
  strings:
    $ver = { 55 44 69 73 6B 73 20 25 73 20 28 62 75 69 6C 74 20 61 67 61 69 6E 73 74 20 25 64 2E 25 64 2E 25 64 29 00 00 00 00 00 00 00 00 ?? ?? ?? ?? 00 }
    $m1 = "gnome-disk-utility %s" ascii
    $m2 = "Closing now stops the running jobs and leads to a corrupt result." ascii
    $m3 = "Error getting udisks client" ascii
  condition:
    $ver and 2 of ($m*)
}

rule fb_l0910_libacl {
  meta:
    extends = "libacl"
    nameless = "true"
    version = "%s (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "$ver"
  strings:
    $ver = /%s [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Usage: %s [-%s] file ..." ascii
    $s2 = "Removing leading '/' from absolute path names" ascii
    $s3 = "  -d, --default           display the default access control list" ascii
    $s4 = "  -a, --access            display the file access control list only" ascii
    $s5 = "  -c, --omit-header       do not display the comment header" ascii
    $s6 = "  -e, --all-effective     print all effective rights" ascii
    $s7 = "  -E, --no-effective      print no effective rights" ascii
    $s8 = "  -s, --skip-base         skip files that only have the base entries" ascii
    $s9 = "  -t, --tabular           use tabular output format" ascii
  condition:
    $ver and 5 of ($s*)
}

