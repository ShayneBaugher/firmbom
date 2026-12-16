// firmbom YARA rules, 10x10 lane 0906: wave 9: release versions for detections that report none
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0906_geos {
  meta:
    extends = "geos"
    version = "(?P<version>[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2})"
    version_strings = "$ver"
  strings:
    // GEOS version constant "3.11.1" stored NUL-terminated right before the CAPI version "1.18.0"
    $ver = /[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00{1,4}[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $n   = "libgeos.so." ascii
    $s1  = "This method does not support GeometryCollection arguments" ascii
    $s2  = "Empty obstacles geometry is not supported" ascii
    $s3  = "PreparedGeometry constructed with null Geometry object" ascii
    $s4  = "GeometryFixer::getResult called on unknown geometry type" ascii
  condition:
    $ver and $n and 2 of ($s*)
}


rule fb_l0906_mpdecimal {
  meta:
    extends = "mpdecimal"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "$ver"
  strings:
    // mpd_version() constant: NUL-terminated "2.5.1", stored next to the Infinity/NaN class names; a whole
    // string (NUL before it too), not the tail of a symbol version ("GLIBC_2.2.5" in .dynstr, Ubuntu 22.04)
    $ver = /\x00[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $n   = "mpdecimal.c" ascii
    $s1  = "add_size_t(): overflow: check the context" ascii
    $s2  = "mul_size_t(): overflow: check the context" ascii
    $s3  = "sub_size_t(): overflow: check the context" ascii
  condition:
    $ver and $n and 2 of ($s*)
}
