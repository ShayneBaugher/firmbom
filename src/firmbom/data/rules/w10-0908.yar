// firmbom YARA rules, 10x10 lane 0908: wave 9: release versions for detections that report none
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0908_fcitx5_configtool {
  meta:
    extends = "fcitx5_configtool"
    version = "fcitx5-config-qt\\x00+(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "ver"
  strings:
    $ver = /fcitx5-config-qt\x00{1,8}[0-9]+\.[0-9]+\.[0-9]+\x00{1,4}Fcitx Configuration/
    $n1 = "fcitx5-configtool" ascii
    $n2 = "Fcitx Configuration" ascii
  condition:
    $ver and $n1 and $n2
}
rule fb_l0908_googletest {
  meta:
    extends = "googletest"
    version = "googletest-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/"
    version_strings = "ver"
  strings:
    $ver = /googletest-[0-9]+\.[0-9]+\.[0-9]+\/googletest\// ascii
    $m1 = "Global test environment set-up." ascii
    $m2 = "Repeating all tests (iteration %d) . . ." ascii
    $m3 = "Randomizing tests' orders with a seed of %d ." ascii
    $m4 = "Could not write to the test shard status file" ascii
  condition:
    $ver and 2 of ($m*)
}


rule fb_l0908_recutils {
  meta:
    extends = "recutils"
    version = "^(?P<version>[0-9]+\\.[0-9]+)\\x00+%s \\(GNU %s\\)"
    version_strings = "ver"
  strings:
    $ver = /[0-9]\.[0-9]\x00{5}%s \(GNU %s\)/
    $n1 = "GNU recutils" ascii
    $n2 = "http://www.gnu.org/software/recutils/" ascii
    $n3 = "bug-recutils@gnu.org" ascii
  condition:
    $ver and $n1 and 1 of ($n2, $n3)
}


rule fb_l0908_wl_clipboard {
  meta:
    extends = "wl_clipboard"
    version = "wl-clipboard (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "ver"
  strings:
    $ver = /wl-clipboard [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $m1 = "wl-copy-buffer-XXXXXX" ascii
    $m2 = "Use \"wl-paste --list-types\" to view available types." ascii
  condition:
    $ver and 1 of ($m*)
}


rule fb_l0908_zim_tools {
  meta:
    extends = "zim_tools"
    version = "zim-tools \\x00+(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "ver"
  strings:
    $ver = /zim-tools \x00+[0-9]+\.[0-9]+\.[0-9]+/
    $m1 = "Zimcheck version is " ascii
    $m2 = "zimbench benchmarks a ZIM file reading speed." ascii
    $m3 = "zimcheck checks the quality of a ZIM file." ascii
  condition:
    $ver and 1 of ($m*)
}

