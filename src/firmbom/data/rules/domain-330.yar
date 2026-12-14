// firmbom YARA rules, lane 330: Wave 3 version depth: release versions for existing signatures (text, language, development)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l330_avrdude {
  meta:
    id = "yara:fb_l330_avrdude"
    extends = "avrdude"
    version = "(?P<version>[0-9]+\\.[0-9]+-20[0-9]{6})"
  strings:
    $v = /[0-9]\.[0-9]+-20[0-9]{6}/
    $s1 = "avrdude version %s, URL: <http://savannah.nongnu.org/projects/avrdude/>" ascii
    $s2 = "avrdude version %s, URL: <https://github.com/avrdudes/avrdude>" ascii
    $s3 = "Atmel STK500 Version 1.x firmware" ascii
  condition:
    2 of ($s*) or ($v and 1 of ($s*))
}


rule fb_l330_bmake {
  meta:
    id = "yara:fb_l330_bmake"
    extends = "bmake"
    nameless = "true"
    version = "(?P<version>20[0-9]{6})"
  strings:
    $v = /20[0-9]{6}/
    $s1 = "A failure has been detected in another branch of the parallel make" ascii
    $s2 = "make warning: %s: %s." ascii
    $s3 = "usage: %s [-BeikNnqrstWwX] " ascii
    $s4 = "MAKE_VERSION" ascii
    $s5 = ".MAKE.JOB.PREFIX" ascii
    $s6 = "Skipping meta for %s: no .OBJDIR" ascii
    $s7 = ".MAKE.MAKEFILE_PREFERENCE" ascii
    $s8 = ".MAKE.DEPENDFILE" ascii
    $s9 = ".MAKE.DIE_QUIETLY" ascii
  condition:
    $v and 5 of ($s*)
}
rule fb_l330_liblouis {
  meta:
    id = "yara:fb_l330_liblouis"
    extends = "liblouis"
    version = "(?P<version>[23]\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[23]\.[0-9]{1,2}\.[0-9]{1,2}/
    $s1 = "liblouis: Insufficient memory" ascii
    $s2 = "Translation complete: outlen=%d" ascii
    $s3 = "Not a braille indicator opcode." ascii
    $s4 = "%s could not be compiled" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l330_libodfgen {
  meta:
    id = "yara:fb_l330_libodfgen"
    extends = "libodfgen"
    version = "(?P<version>0\\.1\\.[0-9]{1,2})"
  strings:
    $v = /0\.1\.[0-9]{1,2}/
    $n = "libodfgen/" ascii
    $s1 = "librevenge:start-opacity" ascii
    $s2 = "librevenge:path-action" ascii
    $s3 = "draw:fill-image-ref-point-x" ascii
  condition:
    $v and $n and 2 of ($s*)
}

rule fb_l330_lua_cjson {
  meta:
    id = "yara:fb_l330_lua_cjson"
    extends = "lua_cjson"
    version = "(?P<version>2\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /2\.1\.[0-9]/
    $s1 = "Memory allocation error in CJSON protected call" ascii
    $s2 = "BUG: Unable to fetch CJSON configuration" ascii
    $s3 = "JSON parser does not support UTF-16 or UTF-32" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l330_mbtserver {
  meta:
    id = "yara:fb_l330_mbtserver"
    extends = "mbtserver"
    version = "(?P<version>0\\.[0-9]+(?:\\.[0-9]+)?)"
  strings:
    $v = /0\.1[0-9]/
    $s1 = "usage:  mbtserver --config=config-file" ascii
    $s2 = "or      mbtserver -s settings-file -S port" ascii
    $s3 = "or      mbtserver {MbtOptions} -S port" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l330_opencc {
  meta:
    id = "yara:fb_l330_opencc"
    extends = "opencc"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $b = "Open Chinese Convert (OpenCC) Command Line Tool" ascii
    $v = /1\.1\.[0-9]{1,2}/
    $r = "Bug Report: http://github.com/BYVoid/OpenCC/issues" ascii
  condition:
    $b and $r and $v
}

rule fb_l330_slang {
  meta:
    id = "yara:fb_l330_slang"
    extends = "slang"
    version = "(?<!SLANG)(?P<version>2\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /2\.3\.[0-9]{1,2}/
    $s1 = "Module %s is incompatible with this version of S-Lang" ascii
    $s2 = "The Terminal not powerful enough for S-Lang's SLsmg interface" ascii
    $s3 = "Character map inversion must specify a many-to-one mapping" ascii
    $s4 = "libslang.so.2" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l330_tcl {
  meta:
    id = "yara:fb_l330_tcl"
    extends = "tcl"
    version = "(?P<version>8\\.6\\.[0-9]{1,2})"
  strings:
    $v = /8\.6\.[0-9]{1,2}/
    $s1 = "tcl_patchLevel" ascii
    $s2 = "max size for a Tcl value (%d bytes) exceeded" ascii
    $s3 = "problem making 'encoding' safe: %s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l330_ttf2ufm {
  meta:
    id = "yara:fb_l330_ttf2ufm"
    extends = "ttf2ufm"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]\.[0-9]\.[0-9]/
    $s1 = "ttf2pt1 [-<opts>] [-l language | -L file] <ttf-file> [<fontname>]" ascii
    $s2 = "  -V - print ttf2pt1 version number" ascii
    $s3 = "**** map file '%s' requires plane name" ascii
    $s4 = "ttf2ufm project" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l330_xmlstarlet {
  meta:
    id = "yara:fb_l330_xmlstarlet"
    extends = "xmlstarlet"
    version = "(?P<version>1\\.6\\.[0-9]+)"
  strings:
    $v = /1\.6\.[0-9]{1,2}/
    $s1 = "XMLStarlet is a command line toolkit to query/edit/check/transform" ascii
    $s2 = "XMLStarlet Toolkit: Command line utilities for XML" ascii
    $s3 = "XMLStarlet Toolkit: XML canonicalization" ascii
  condition:
    $v and 2 of ($s*)
}

