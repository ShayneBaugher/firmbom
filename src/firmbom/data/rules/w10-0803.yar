// firmbom YARA rules, 10x10 lane 0803: wave 8: embedded scripting runtimes, interpreters and their native extensions
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0803_crc32c {
  meta:
    name = "crc32c"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    description = "crc32c Python C extension (ICRAR); versionless binary"
  strings:
    $c1 = "crc32c: software mode disabled and no hardware acceleration found, can't calculate checksum" ascii
    $c2 = "crc32c.crc32 will be eventually removed, use crc32c.crc32c instead" ascii
    $c3 = "Hardware extensions providing a crc32c hardware instruction are not available in" ascii
    $c4 = "src/crc32c/ext/_crc32c.c" ascii
    $c5 = "CRC32C_SKIP_HW_PROBE" ascii
  condition:
    3 of ($c*)
}


rule fb_l0803_greenlet {
  meta:
    name = "greenlet"
    license = "MIT"
    origin = "open-source"
    description = "greenlet C extension (versionless: the binary carries no release string)"
  strings:
    $g1 = "Killing the greenlet because all references have vanished." ascii
    $g2 = "cannot switch to a garbage collected greenlet" ascii
    $g3 = "cannot switch to a different thread (which happens to have exited)" ascii
    $g4 = "Beginning in greenlet 2.0, greenlet tries to find and dispose of greenlets" ascii
    $g5 = "greenlet context must be a contextvars.Context or None" ascii
  condition:
    3 of ($g*)
}


rule fb_l0803_httptools {
  meta:
    name = "httptools"
    license = "MIT"
    origin = "open-source"
    description = "httptools Cython HTTP parser extension (llhttp binding); versionless binary"
  strings:
    $h1 = "httptools/parser/parser.pyx" ascii
    $h2 = "httptools.parser.parser.HttpParser.set_dangerous_leniencies" ascii
    $h3 = "httptools.parser.parser.HttpParser._maybe_call_on_header" ascii
    $h4 = "httptools.parser.parser.HttpResponseParser.get_status_code" ascii
    $h5 = "httptools.parser.parser.cb_on_chunk_header" ascii
    $h6 = "httptools.parser.parser.parser_error_from_errno" ascii
  condition:
    3 of ($h*)
}


rule fb_l0803_jiter {
  meta:
    name = "jiter"
    license = "MIT"
    origin = "open-source"
    description = "jiter Rust JSON iterator Python extension (pydantic); versionless binary"
  strings:
    $j1 = "Invalid string cache mode, should be `'all'`" ascii
    $j2 = "Invalid partial mode, should be `'off'`, `'on'`, `'trailing-strings'` or a `bool`" ascii
    $j3 = "Invalid float mode, should be `'float'`, `'decimal'` or `'lossless-float'`" ascii
    $j4 = "crates/jiter/src/number_decoder.rs" ascii
    $j5 = "crates/jiter/src/simd/number.rs" ascii
    $j6 = "from_json(json_data, /, *, allow_inf_nan=True, cache_mode=..., partial_mode=..., catch_duplicate_keys=False, float_mode=...)" ascii
  condition:
    3 of ($j*)
}

rule fb_l0803_mmh3 {
  meta:
    name = "mmh3"
    license = "CC0-1.0"
    origin = "open-source"
    description = "mmh3 MurmurHash3 Python C extension; versionless binary"
  strings:
    $p1 = "Strings must be encoded before hashing" ascii
    $p2 = "Buffer must be single dimension" ascii
    $p3 = "A Python front-end to MurmurHash3." ascii
    $p4 = "Hasher for incrementally calculating the murmurhash3_x86_128 hash." ascii
    $p5 = "mmh3_x64_128_stupledigest" ascii
    $p6 = "mmh3.mmh3_32" ascii
  condition:
    3 of ($p*)
}


rule fb_l0803_rapidfuzz {
  meta:
    name = "rapidfuzz"
    license = "MIT"
    origin = "open-source"
    description = "RapidFuzz Cython extensions (fuzz_cpp, process_cpp_impl); versionless binaries"
  strings:
    $f1 = "rapidfuzz.fuzz_cpp.token_set_ratio" ascii
    $f2 = "rapidfuzz.fuzz_cpp.partial_token_set_ratio" ascii
    $f3 = "rapidfuzz.process_cpp_impl.extractOne_list_f64" ascii
    $f4 = "rapidfuzz.process_cpp_impl.preprocess_dict" ascii
    $f5 = "cpp_common.preprocess_strings" ascii
    $f6 = "src/rapidfuzz/fuzz_cpp.pyx" ascii
    $f7 = "implementation of extract_iter for list, scorer using RapidFuzz C-API with the result type" ascii
  condition:
    3 of ($f*)
}


rule fb_l0803_rpds {
  meta:
    name = "rpds"
    license = "MIT"
    origin = "open-source"
    description = "rpds Rust persistent data-structure crate linked into rpds-py extensions; version is the crate release"
    version = "rpds-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/src/"
  strings:
    $v  = /rpds-[0-9]+\.[0-9]+\.[0-9]+\/src\/map\/hash_trie_map\/mod\.rs/
    $m1 = "hash cannot be exhausted if we are on a branch" ascii
    $m2 = "impossible to have collision with a single or no entry" ascii
  condition:
    $v and 1 of ($m*)
}


rule fb_l0803_sharp {
  meta:
    name = "sharp"
    license = "Apache-2.0"
    origin = "open-source"
    cpe = "lovell:sharp"
    description = "sharp Node.js image addon (@img/sharp-linux-*.node); no release string in the binary"
  strings:
    $s1 = "Processed image is too large for the JPEG format" ascii
    $s2 = "Processed image is too large for the HEIF format" ascii
    $s3 = "Input buffer contains unsupported image format" ascii
    $s4 = "4bda9e7e-4913-4dbc-95de-891cbf66598e-errorVal" ascii
    $s5 = "exif-ifd0-Orientation" ascii
    $s6 = "_ZN5sharp20VipsProgressCallBack" ascii
    $s7 = "jpeg-chroma-subsample" ascii
  condition:
    3 of ($s*)
}


rule fb_l0803_sodium_native {
  meta:
    name = "sodium-native"
    license = "MIT"
    origin = "open-source"
    description = "sodium-native Node.js addon (prebuilds/*/sodium-native.node); versionless binary"
  strings:
    $n1 = "sn_sodium_memzero" ascii
    $n2 = "sn_crypto_sign_keypair" ascii
    $n3 = "sn_crypto_secretbox_easy" ascii
    $n4 = "sn_crypto_pwhash" ascii
    $m1 = "buffers must be of same length" ascii
    $m2 = "\"seed\" must be randombytes_SEEDBYTES bytes long" ascii
    $m3 = "failed to create a n-api buffer" ascii
  condition:
    3 of ($n*) or 2 of ($m*)
}


rule fb_l0803_watchfiles {
  meta:
    name = "watchfiles"
    license = "MIT"
    origin = "open-source"
    description = "watchfiles Rust (notify) extension _rust_notify; versionless binary"
  strings:
    $w1 = ", falling back to PollWatcher" ascii
    $w2 = "Error creating poll watcher: " ascii
    $w3 = "_rust_notify.WatchfilesRustInternalError" ascii
    $w4 = "The exception raised when Rust code called from Python panics." ascii
    $w5 = "IO error using recommend watcher: " ascii
  condition:
    3 of ($w*)
}

