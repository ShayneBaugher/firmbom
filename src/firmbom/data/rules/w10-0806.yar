// firmbom YARA rules, 10x10 lane 0806: wave 8: embedded scripting runtimes, interpreters and their native extensions
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0806_cqueues {
  meta:
    id = "yara:fb_l0806_cqueues"
    name = "cqueues"
    license = "MIT"
    origin = "open-source"
    version = "cqueues-rel-(?P<version>[0-9]{8})"
  strings:
    $v = /cqueues-rel-[0-9]{8}\/src\/cqueues\.c/ ascii
    $m1 = "cannot step live cqueue" ascii
    $m2 = "cqueue not yielded" ascii
    $m3 = "cannot resume a coroutine passing internal cqueues._POLL value as first parameter" ascii
    $m4 = "exceeded unchecked error limit (%s)" ascii
    $m5 = "unable to reset continuation queue: %s" ascii
  condition:
    $v and 2 of ($m*)
}


rule fb_l0806_lpty {
  meta:
    id = "yara:fb_l0806_lpty"
    name = "lua-pty"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "luaopen_lpty" ascii
    $m1 = "lpty could not fetch slave tty name: %s" ascii
    $m2 = "error: lpty failed to create new session id." ascii
    $m3 = "error: lpty failed to set the controlling tty." ascii
    $m4 = "lpty expect failed: " ascii
  condition:
    $n and 2 of ($m*)
}


rule fb_l0806_lua_subprocess {
  meta:
    id = "yara:fb_l0806_lua_subprocess"
    name = "subprocess"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "luaopen_subprocess" ascii
    $m1 = "subprocess.c: doneproc: not a proc" ascii
    $m2 = "subprocess.c: XXX: SP_LIST IS NIL" ascii
    $m3 = "subprocess.c: XXX: cannot find proc object for pid %d" ascii
    $m4 = "STDOUT must be used only for stderr" ascii
  condition:
    $n and 2 of ($m*)
}

rule fb_l0806_lua_zlib {
  meta:
    id = "yara:fb_l0806_lua_zlib"
    name = "lua-zlib"
    license = "MIT"
    origin = "open-source"
    version = "lua-zlib \\$Id: [0-9a-f]+ \\$\\s+\\(tag: v(?P<version>[0-9]+\\.[0-9]+)\\)"
  strings:
    $id = /lua-zlib \$Id: [0-9a-f]{40} \$/ ascii
    $e1 = "RequiresDictionary: input stream requires a dictionary to be deflated (%s) at %s line %d" ascii
    $e2 = "IncompatibleLibrary: built with version %s, but dynamically linked with version %s (%s) at %s line %d" ascii
    $e3 = "IllegalState: calling %s function when stream was previously closed" ascii
    $e4 = "InvalidInput: input string does not conform to zlib format or checksum failed at %s line %d" ascii
  condition:
    $id and 2 of ($e*)
}


rule fb_l0806_luabitop {
  meta:
    id = "yara:fb_l0806_luabitop"
    name = "bitop"
    license = "MIT"
    origin = "open-source"
    supplier = "Mike Pall"
  strings:
    $p = /liblua5\.[1-4]-bitop\.so\.0/ ascii
    $m1 = "bit library self-test failed (%s)" ascii
    $m2 = "compiled with incompatible luaconf.h" ascii
    $f = "luaopen_bit" ascii
  condition:
    $p and $m1 and ($m2 or $f)
}


rule fb_l0806_lualdap {
  meta:
    id = "yara:fb_l0806_lualdap"
    name = "lualdap"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "luaopen_lualdap" ascii
    $m1 = "LuaLDAP: LDAP connection is closed" ascii
    $m2 = "LuaLDAP: no search specification" ascii
    $m3 = "LuaLDAP: result timeout expired" ascii
    $m4 = "LuaLDAP: too many attributes" ascii
  condition:
    $n and 2 of ($m*)
}


rule fb_l0806_mujs {
  meta:
    id = "yara:fb_l0806_mujs"
    name = "mujs"
    license = "ISC"
    origin = "open-source"
    supplier = "Artifex Software"
  strings:
    $n = "Welcome to MuJS " ascii
    $u = "Usage: mujs [options] [script [scriptArgs*]]" ascii
    $e = "Could not initialize MuJS." ascii
    $r = "function statements are not standard" ascii
  condition:
    $n and 2 of ($u,$e,$r)
}


rule fb_l0806_ujson {
  meta:
    id = "yara:fb_l0806_ujson"
    name = "ujson"
    license = "BSD-3-Clause"
    origin = "open-source"
    supplier = "Electronic Arts (UltraJSON project)"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00+__version__/
    $n = "ujson.JSONDecodeError" ascii
    $e1 = "Unexpected character found when decoding 'NaN'" ascii
    $e2 = "Unexpected character found when decoding 'Infinity'" ascii
    $e3 = "__json__() should return str or bytes, got %s" ascii
  condition:
    $v and $n and 1 of ($e*)
}


rule fb_l0806_zope_interface {
  meta:
    id = "yara:fb_l0806_zope_interface"
    name = "zope.interface"
    license = "ZPL-2.1"
    origin = "open-source"
    supplier = "Zope Foundation"
  strings:
    $n1 = "_zope_interface_coptimizations.LookupBase" ascii
    $m1 = "C optimizations for zope.interface" ascii
    $m2 = "zope.interface.declarations.Implements is not a type" ascii
    $m3 = "Base class for verifying adapter registries." ascii
    $m4 = "Interface base type providing __call__ and __adapt__" ascii
  condition:
    $n1 and 2 of ($m*)
}

