// firmbom YARA rules, 10x10 lane 0709: wave 7: camera, audio and media libraries
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0709_openal_soft_version {
  meta:
    extends = "openal_soft"
    version = "1\\.1 ALSOFT (?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v    = /1\.1 ALSOFT [0-9]+\.[0-9]+\.[0-9]+/
    $name = "OpenAL Soft" ascii
    $m1   = "alGetBufferSamplesSOFT not supported" ascii
    $m2   = "alIsBufferFormatSupportedSOFT not supported" ascii
    $f    = "alsoft_get_version" ascii
  condition:
    $v and $name and 1 of ($m*) and $f
}
