// firmbom YARA rules, 10x10 lane 0809: wave 8: embedded scripting runtimes, interpreters and their native extensions
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0809_chez_scheme {
  meta:
    name = "Chez Scheme"
    license = "Apache-2.0"
    origin = "open-source"
    supplier = "Cisco Systems"
    version = "(?P<version>\\d+\\.\\d+\\.\\d+)"
    id = "yara:fb_l0809_chez_scheme"
  strings:
    $v   = /\x00[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00{1,3}unexpected shared library version/
    $s1  = "CHEZSCHEMELIBDIRS" ascii
    $s2  = "CHEZSCHEMELIBEXTS" ascii
    $s3  = "incompatible fasl-object version ~a found in ~a" ascii
    $s4  = "print version and exit" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0809_gnu_smalltalk {
  meta:
    name = "GNU Smalltalk"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    supplier = "Free Software Foundation"
    version = "(?P<version>\\d+\\.\\d+\\.\\d+)"
    id = "yara:fb_l0809_gnu_smalltalk"
  strings:
    $v   = /\x00[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00{1,3}GNU Smalltalk version/
    $s1  = "GNU Smalltalk ready" ascii
    $s2  = "Couldn't load image file %s" ascii
    $s3  = "image bootstrap failed, use option --kernel-directory" ascii
    $s4  = "cannot redefine a trusted method as untrusted" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0809_nickle {
  meta:
    name = "Nickle"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    supplier = "Keith Packard"
    version = "(?P<version>\\d+\\.\\d+)"
    id = "yara:fb_l0809_nickle"
  strings:
    $v   = /format\x00{1,2}[0-9]{1,3}\.[0-9]{1,3}\x00{1,4}version/
    $s1  = "nickle: NICKLESTART environment var points at bad code" ascii
    $s2  = " Exit from the nickle environment with code 'i'." ascii
    $s3  = " Load a C extension, a shared library, into nickle," ascii
    $s4  = "NICKLE_MEM_STRESS" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0809_yorick {
  meta:
    name = "Yorick"
    license = "NOASSERTION"
    origin = "open-source"
    supplier = "Dave Munro"
    version = "(?P<version>\\d+\\.\\d+\\.\\d+)"
    id = "yara:fb_l0809_yorick"
  strings:
    $v   = /origin_status\x00{2,3}[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00{1,2}/
    $s1  = "yorick: quitting on fatal error" ascii
    $s2  = "yorick: quitting on error in batch mode" ascii
    $s3  = "Yorick write cannot handle %n format, use strlen(swrite())" ascii
    $s4  = "Yorick read cannot handle %c format, use %1s or %1[...]" ascii
  condition:
    $v and 2 of ($s*)
}
