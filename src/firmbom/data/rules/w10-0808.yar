// firmbom YARA rules, 10x10 lane 0808: wave 8: embedded scripting runtimes, interpreters and their native extensions
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0808_msgpack_python {
  meta:
    name = "msgpack-python"
    license = "Apache-2.0"
    origin = "open-source"
    purl_type = "generic"
  strings:
    $n1 = "msgpack._cmsgpack.Unpacker.read_array_header" ascii
    $n2 = "msgpack._cmsgpack.Packer.pack_map_header" ascii
    $m1 = "Module '_cmsgpack' has already been imported. Re-initialisation is not supported." ascii
    $m2 = "Raises ``FormatError`` when *packed* is not valid msgpack." ascii
    $m3 = "Pack *pairs* as msgpack map type." ascii
  condition:
    1 of ($n*) and 2 of ($m*)
}

rule fb_l0808_php_fpm {
  meta:
    extends = "php"
    version = "X-Powered-By: PHP/(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /X-Powered-By: PHP\/[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $f1 = "<head><title>PHP-FPM Status Page</title></head>" ascii
    $f2 = "# HELP phpfpm_up Could pool %s using a %s PM on PHP-FPM be reached?" ascii
    $f3 = "<h1 class=\"p\">PHP Version %s</h1>" ascii
    $f4 = "fpm-fcgi" ascii
  condition:
    $v and 2 of ($f*)
}

rule fb_l0808_wasmedge {
  meta:
    name = "WasmEdge"
    license = "Apache-2.0"
    origin = "open-source"
    purl_type = "generic"
    version = "(?P<version>0\\.1[0-9]\\.[0-9]{1,2})"
  strings:
    $v  = /\x000\.1[0-9]\.[0-9]{1,2}\x00/
    $s1 = "WasmEdge_VersionGetMajor" ascii
    $s2 = "WasmEdge_ExecutorInstantiate" ascii
    $m1 = "Memory Instance: Unable to find usable memory address." ascii
    $m2 = "wasm module hasn't passed validation yet" ascii
    $m3 = "AOT runtime is disabled in this build" ascii
  condition:
    $v and 1 of ($s*) and 2 of ($m*)
}

rule fb_l0808_zstandard {
  meta:
    name = "zstandard"
    license = "BSD-3-Clause"
    origin = "open-source"
    purl_type = "pypi"
    version = "(?P<version>0\\.[0-9]{1,2}\\.[0-9]{1,2})"
  strings:
    $v  = /\x000\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $n1 = "Interface to zstandard" ascii
    $n2 = "zstandard.backend_c.ZstdDecompressor" ascii
    $m1 = "zstd decompression streams cannot be seeked with SEEK_END" ascii
    $m2 = "chunk %zd is too small to contain a zstd frame" ascii
    $m3 = "could not initialize zstd thread pool" ascii
    $m4 = "dict_data must be zstd.ZstdCompressionDict" ascii
  condition:
    $v and 1 of ($n*) and 2 of ($m*)
}
