// firmbom YARA rules, lane 05: Automotive: DDS, shared memory and robotics middleware
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l05_opendds {
  meta:
    id = "yara:fb_l05_opendds"
    extends = "opendds"
  strings:
    $s1 = "This is OpenDDS" ascii
    $s2 = "there are %B domain participant(s) that must be deleted before shutdown can occur" ascii
    $s3 = "It is recommended to delete them before shutdown." ascii
    $s4 = "Unable to enable monitor factory." ascii
    $s5 = "Could not open network config monitor" ascii
  condition:
    3 of them
}