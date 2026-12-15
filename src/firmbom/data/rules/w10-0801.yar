// firmbom YARA rules, 10x10 lane 0801: wave 8: embedded scripting runtimes, interpreters and their native extensions
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0801_better_sqlite3 {
  meta:
    name = "better-sqlite3"
    license = "MIT"
    origin = "open-source"
  strings:
    $n1 = "./src/better_sqlite3.lzz" ascii
    $m1 = "The database connection is not open" ascii
    $m2 = "This database connection is busy executing a query" ascii
    $m3 = "Too many active database iterators" ascii
    $m4 = "The supplied SQL string contains more than one statement" ascii
    $m5 = "Statements can only be constructed by the db.prepare() method" ascii
    $m6 = "The bind() method can only be invoked once per statement object" ascii
  condition:
    $n1 and 3 of ($m*)
}

rule fb_l0801_frozendict {
  meta:
    name = "frozendict"
    license = "LGPL-3.0"
    origin = "open-source"
  strings:
    $p1 = "/project/src/frozendict/c_src/3_10" ascii
    $d1 = "An immutable version of dict." ascii
    $d2 = "frozendict.frozendict() -> returns an empty immutable dictionary" ascii
    $d3 = "frozendict.frozendict(mapping) -> returns an immutable dictionary initialized from a mapping object's" ascii
    $d4 = "frozendict.frozendict(**kwargs) -> returns an immutable dictionary initialized with the name=value pairs" ascii
  condition:
    $p1 and 2 of ($d*)
}
rule fb_l0801_lupa {
  meta:
    name = "lupa"
    license = "MIT"
    origin = "open-source"
  strings:
    $n1 = "lupa/lua54.c" ascii
    $n2 = "lupa/lock.pxi" ascii
    $q1 = "lupa.lua54.LuaRuntime.set_max_memory" ascii
    $q2 = "lupa.lua54.LuaRuntime.reraise_on_exception" ascii
    $q3 = "lupa.lua54.LuaRuntime._source_encode" ascii
    $m1 = "unknown attribute '%s'" ascii
    $m2 = "PANIC: unprotected error in call to Lua API (%s)" ascii
  condition:
    ($n1 or $n2) and 2 of ($q*) and 1 of ($m*)
}

rule fb_l0801_msgspec {
  meta:
    name = "msgspec"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n1 = "msgspec.json.Decoder(%U)" ascii
    $m1 = "%R.__msgspec_cache__ has been overwritten" ascii
    $m2 = "Expected `rename[field]` to return a `str` or `None`, got `%.200s`" ascii
    $m3 = "builtin_types must be an iterable of types" ascii
    $m4 = "`%s` must be finite, %R is not supported" ascii
    $m5 = "JSON is malformed: %s (byte %zd)" ascii
    $m6 = "Enum values must be strings" ascii
  condition:
    $n1 and 3 of ($m*)
}

rule fb_l0801_node_sqlite3 {
  meta:
    name = "node-sqlite3"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n1 = "node_sqlite3.node" ascii
    $m1 = "Backup is already finished" ascii
    $m2 = "Database handle is closed" ascii
    $m3 = "Statement is already finalized" ascii
    $m4 = "retryErrors must be an array" ascii
    $m5 = "Source database name expected" ascii
    $m6 = "Direction flag expected" ascii
    $m7 = "limit value must be an integer" ascii
  condition:
    $n1 and 3 of ($m*)
}

rule fb_l0801_orjson {
  meta:
    name = "orjson"
    license = "Apache-2.0 OR MIT"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)__version__"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+__version__/
    $n1 = "orjson.JSONDecodeError" ascii
    $s1 = "Input must be bytes, bytearray, memoryview, or str" ascii
    $s2 = "str is not valid UTF-8: surrogates not allowed" ascii
    $s3 = "Integer exceeds 64-bit range" ascii
    $s4 = "numpy array is not C contiguous; use ndarray.tolist() in default" ascii
    $s5 = "orjson.Fragment's content is not of type bytes or str" ascii
  condition:
    $v and $n1 and 2 of ($s*)
}


rule fb_l0801_pforth {
  meta:
    name = "pForth"
    license = "ISC"
    origin = "open-source"
    version = "PForth V(?P<version>[0-9][0-9.]*)"
  strings:
    $v  = /PForth V[0-9][0-9.]*/ ascii
    $m1 = "pForth loading dictionary from file " ascii
    $m2 = "dictionary has no names" ascii
    $m3 = "endian-ness of dictionary does not match code" ascii
    $m4 = "not compiled in this version of PForth." ascii
    $m5 = "stack depth changed between : and ; . Probably unbalanced conditional" ascii
  condition:
    $v and 2 of ($m*)
}

rule fb_l0801_picolisp {
  meta:
    name = "PicoLisp"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $n1 = "$PilHome" ascii
    $m1 = "Super parentheses mismatch" ascii
    $m2 = "Bad dotted pair" ascii
    $m3 = "Reentrant coroutine" ascii
    $m4 = "Coroutine not found" ascii
    $m5 = "Discarding incomplete transaction" ascii
    $m6 = "Last transaction not completed: Rollback" ascii
    $m7 = "External symbol expected" ascii
  condition:
    5 of them
}

rule fb_l0801_psutil {
  meta:
    name = "psutil"
    license = "BSD-3-Clause"
    origin = "open-source"
    cpe = "giampaolo:psutil"
  strings:
    $p1 = "psutil/arch/linux/proc.c" ascii
    $p2 = "psutil/arch/linux/disk.c" ascii
    $p3 = "psutil-debug [%s:%d]> " ascii
    $m1 = "assume no such process (originated from %s)" ascii
    $m2 = "assume access denied (originated from %s)" ascii
    $f1 = "proc_ioprio_get" ascii
    $f2 = "psutil_proc_cpu_affinity_get" ascii
  condition:
    2 of ($p*) and 2 of ($m*) and 1 of ($f*)
}

rule fb_l0801_pypy {
  meta:
    name = "PyPy"
    license = "MIT"
    origin = "open-source"
    cpe = "pypy:pypy"
    version = "\\[PyPy (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) with"
  strings:
    $v  = /\[PyPy [0-9]+\.[0-9]+\.[0-9]+ with / ascii
    $m1 = "get_objects(generation=None) accepts only None on PyPy" ascii
    $m2 = "sys.getsizeof(object, default) will always return default on PyPy" ascii
    $m3 = "(For PyPy, see https://foss.heptapod.net/pypy/pypy/-/issues/2274)" ascii
    $m4 = "cannot be rendered as a plain raw address on PyPy" ascii
  condition:
    $v and 2 of ($m*)
}

rule fb_l0801_python_rapidjson {
  meta:
    name = "python-rapidjson"
    license = "MIT"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+)\\x00+__version__"
  strings:
    $v  = /[0-9]+\.[0-9]+\x00+__version__/
    $n1 = "rapidjson.JSONDecodeError" ascii
    $m1 = "Combining NM_NATIVE with NM_DECIMAL is not supported" ascii
    $m2 = "Invalid datetime_mode" ascii
    $m3 = "Invalid number_mode" ascii
    $m4 = "datetime_mode must be a non-negative int" ascii
  condition:
    $v and $n1 and 2 of ($m*)
}

rule fb_l0801_ruamel_yaml_clib {
  meta:
    name = "ruamel.yaml.clib"
    license = "MIT"
    origin = "open-source"
  strings:
    $n1 = "_ruamel_yaml.pyx" ascii
    $n2 = "_ruamel_yaml.c" ascii
    $q1 = "ruamel.yaml.clib._ruamel_yaml.CParser._parse_next_event" ascii
    $q2 = "ruamel.yaml.clib._ruamel_yaml.CEmitter._emitter_error" ascii
    $q3 = "ruamel.yaml.clib._ruamel_yaml.CParser._event_to_object" ascii
    $q4 = "ruamel.yaml.clib._ruamel_yaml.CParser._token_to_object" ascii
    $q5 = "ruamel.yaml.clib._ruamel_yaml.get_version_string" ascii
  condition:
    ($n1 or $n2) and 3 of ($q*)
}
