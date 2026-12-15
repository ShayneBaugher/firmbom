// firmbom YARA rules, 10x10 lane 0807: wave 8: embedded scripting runtimes, interpreters and their native extensions
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0807_lanes {
  meta:
    name = "lanes"
    license = "MIT"
    origin = "open-source"
    version = "lanes-(?P<version>\\d+\\.\\d+\\.\\d+)/src/"
    id = "yara:fb_l0807_lanes"
  strings:
    $v = /lanes-[0-9]+\.[0-9]+\.[0-9]+\/src\/threading\.c/ ascii
    $m1 = "force-killed lane failed to terminate within %f second" ascii
    $m2 = "hook count cannot be < 1" ascii
    $m3 = "cancel timeout cannot be < 0" ascii
    $m4 = "lanes receiving deep userdata should register the 'package' library" ascii
    $m5 = "failed to copy settings when loading lanes.core" ascii
  condition:
    $v and 2 of ($m*)
}


rule fb_l0807_lua_ev {
  meta:
    name = "lua-ev"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
    id = "yara:fb_l0807_lua_ev"
  strings:
    $m1 = "libev init failed, perhaps LIBEV_FLAGS environment variable  is causing it to select a bad backend?" ascii
    $m2 = "repeat must be greater than or equal to 0" ascii
    $m3 = "after must be greater than 0" ascii
    $t1 = "ev{timer}" ascii
    $t2 = "ev{loop}" ascii
    $t3 = "ev{stat}" ascii
    $t4 = "ev{io}" ascii
    $t5 = "ev{child}" ascii
    $t6 = "ev{async}" ascii
    $t7 = "ev{idle}" ascii
    $t8 = "ev{signal}" ascii
  condition:
    $m1 and 1 of ($m2, $m3) and 5 of ($t*)
}


rule fb_l0807_regex {
  meta:
    name = "regex"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l0807_regex"
  strings:
    $p1 = "regex_3/_regex.c" ascii
    $p2 = "regex._regex_core" ascii
    $m1 = "regex timed out" ascii
    $m2 = "invalid RE code" ascii
    $m3 = "The regex matching flags." ascii
    $m4 = "Compiled regex object" ascii
  condition:
    $p1 and $p2 and 2 of ($m*)
}


rule fb_l0807_simplejson {
  meta:
    name = "simplejson"
    license = "MIT"
    origin = "open-source"
    cpe = "simplejson_project:simplejson"
    id = "yara:fb_l0807_simplejson"
  strings:
    $s1 = "simplejson speedups" ascii
    $s2 = "simplejson._speedups.Encoder" ascii
    $s3 = "simplejson._speedups.Scanner" ascii
    $s4 = "simplejson.raw_json" ascii
    $m1 = "Out of range float values are not JSON compliant" ascii
    $m2 = "Expecting property name enclosed in double quotes" ascii
  condition:
    ($m1 or $m2) and 2 of ($s*)
}

