// firmbom YARA rules, 10x10 lane 0903: wave 9: release versions for detections that report none
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0903_elogind {
  meta:
    extends = "elogind"
    version = "elogind (?P<version>[0-9]+\\.[0-9]+(?:\\.[0-9]+)?) \\("
    version_strings = "$ver"
  strings:
    $ver  = /elogind [0-9]+\.[0-9]+(\.[0-9]+)? \([0-9.]+\)/ ascii
    $n1   = "name=elogind" ascii
    $m1   = "Failed to create /run/nologin: %m" ascii
    $m2   = "/etc/elogind" ascii
  condition:
    $ver and $n1 and $m1 and $m2
}
