// firmbom YARA rules, 10x10 lane 0810: wave 8: embedded scripting runtimes, interpreters and their native extensions
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0810_aiohttp_http_parser {
  meta:
    name = "aiohttp"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l0810_aiohttp_http_parser"
  strings:
    // no release is stored in the Cython parser; the identity comes from its own module source and symbol names
    $f1 = "aiohttp/_http_parser.pyx" ascii
    $f2 = "aiohttp._http_parser.HttpParser._on_header_field" ascii
    $f3 = "aiohttp._http_parser.HttpParser._on_chunk_header" ascii
    $f4 = "aiohttp._http_parser.HttpResponseParser._on_status_complete" ascii
    $f5 = "aiohttp._http_parser.HttpParser.set_upgraded" ascii
    $l1 = "llhttp_set_lenient_optional_crlf_after_chunk" ascii
  condition:
    3 of ($f*) and $l1
}


rule fb_l0810_charset_normalizer_md {
  meta:
    name = "charset-normalizer"
    license = "MIT"
    origin = "open-source"
    id = "yara:fb_l0810_charset_normalizer_md"
  strings:
    // mypyc-compiled modules: no release constant, versionless identity from their source paths and symbols
    $md1 = "src/charset_normalizer/md.pyx" ascii
    $md2 = "charset_normalizer.md.mess_ratio" ascii
    $md3 = "charset_normalizer.md._initialize_suspicious_ranges" ascii
    $md4 = "charset_normalizer.md.SuspiciousDuplicateAccentPlugin._feed" ascii
    $cd1 = "src/charset_normalizer/cd.pyx" ascii
    $cd2 = "charset_normalizer.cd.coherence_ratio" ascii
    $cd3 = "Merge coherence ratios by language." ascii
    $cd4 = "Return the language association for a multi-byte encoding." ascii
  condition:
    2 of ($md*) or 2 of ($cd*)
}
rule fb_l0810_cryptography_rust {
  meta:
    name = "cryptography"
    cpe = "pyca:cryptography"
    license = "Apache-2.0 OR BSD-3-Clause"
    origin = "open-source"
    version = "(?P<version>\\d+\\.\\d+\\.\\d+)"
    id = "yara:fb_l0810_cryptography_rust"
  strings:
    // the python package release, NUL-terminated and followed by the bundled OpenSSL banner
    $v  = /\x00[0-9]+\.[0-9]+\.[0-9]+\x00\x00OpenSSL [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $n1 = "Unable to load PEM file. See https://cryptography.io/en/latest/faq/#why-can-t-i-import-my" ascii
    $n2 = "In a future version of cryptography, an exception will be raised." ascii
    $n3 = "use an exception in a future release of cryptography." ascii
    $p1 = "src/rust/cryptography-openssl/src/hmac.rs" ascii
    $p2 = "cryptography.hazmat.bindings._rust.x509.Verification" ascii
  condition:
    $v and 2 of ($n*) and 1 of ($p*)
}


rule fb_l0810_ecl {
  meta:
    name = "ecl"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    version = "ecl-(?P<version>\\d+\\.\\d+\\.\\d+)/"
    id = "yara:fb_l0810_ecl"
  strings:
    $v  = /\/ecl-[0-9]+\.[0-9]+\.[0-9]+\// ascii
    $s1 = "ECL (Embeddable Common-Lisp) " ascii
    $s2 = "ECL is free software, and you are welcome to redistribute it" ascii
    $s3 = "Cannot change option ~D while ECL is running" ascii
    $s4 = "Missing argument after command line option ~A." ascii
    $s5 = "Usage: ecl [-? | --help]" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0810_grpcio_cygrpc {
  meta:
    extends = "grpc"
    origin = "open-source"
    version = "C-core \\x00 ?(?P<version>\\d+\\.\\d+\\.\\d+)"
    id = "yara:fb_l0810_grpcio_cygrpc"
  strings:
    // the C-core release is stored as its own NUL-terminated string after the "C-core " label
    $v  = /C-core \x00 [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $n  = "gRPC C-core " ascii
    $s1 = "Mismatch of local and peer rpc protocol versions." ascii
    $s2 = "Conversion from certificate string to BIO failed." ascii
    $s3 = "Conversion from crl string to BIO failed." ascii
    $s4 = "TLS min version must not be higher than max version." ascii
    $s5 = "grpc-c/%s (%s; %s)" ascii
  condition:
    $v and $n and 2 of ($s*)
}


rule fb_l0810_spidev {
  meta:
    name = "spidev"
    license = "MIT"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+)"
    id = "yara:fb_l0810_spidev"
  strings:
    // the module's release constant, a NUL-terminated "3.8" bridged into the "__version__" name
    $v  = /[0-9]+\.[0-9]+\x00+__version__\x00/ ascii
    $s1 = "The max_speed_hz attribute must be an integer" ascii
    $s2 = "invalid bits_per_word (8 to 32)" ascii
    $s3 = "/sys/module/spidev/parameters/bufsiz" ascii
    $s4 = "Because the SPI device interface is opened R/W, users of this" ascii
    $s5 = "/dev/spidev%d.%d" ascii
  condition:
    $v and 2 of ($s*)
}

