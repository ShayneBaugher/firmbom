// firmbom YARA rules, 10x10 lane 0805: wave 8: embedded scripting runtimes, interpreters and their native extensions
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0805_angelscript {
  meta:
    name = "AngelScript"
    license = "zlib"
    origin = "open-source"
    cpe = "angelscript:angelscript"
    version = "(?P<version>2\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /2\.[0-9]{1,2}\.[0-9]{1,2}\x00{1,4} AS_[0-9A-Z_]{4,20}/
    $n  = "AngelScript" ascii
    $s1 = "Can't inherit from multiple classes" ascii
    $s2 = "Can't form arrays of subtype '%s'" ascii
    $s3 = "Can't call a constructor in switch" ascii
    $s4 = "Unable to resolve auto type" ascii
  condition:
    $v and $n and 2 of ($s*)
}
