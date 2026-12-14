// firmbom YARA rules, lane 18: IoT: storage, filesystems and serialisation
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l18_genext2fs {
  meta:
    name = "genext2fs"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $n1 = "genext2fs" ascii
    $m1 = "too small filesystem" ascii
    $m2 = "copy failed on read" ascii
    $m3 = "copy failed on write" ascii
    $m4 = "input filesystem image" ascii
  condition:
    3 of them
}


rule fb_l18_gumbo {
  meta:
    name = "gumbo-parser"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n1 = "libgumbo.so" ascii
    $m1 = "Invalid UTF8 character 0x%x" ascii
    $m2 = "Premature end of file" ascii
    $m3 = "That tag isn't allowed here" ascii
    $s1 = "gumbo_normalized_tagname" ascii
  condition:
    3 of them
}


rule fb_l18_leveldb_capi_ext {
  meta:
    extends = "leveldb"
  strings:
    $m1 = "Log #%llu: ignoring conversion error: %s" ascii
    $m2 = "Error recovering version set with %d records: %s" ascii
    $s1 = "leveldb_writebatch_iterate" ascii
    $s2 = "leveldb_options_set_filter_policy" ascii
    $s3 = "leveldb_create_default_env" ascii
    $s4 = "leveldb_readoptions_set_verify_checksums" ascii
  condition:
    3 of them
}


rule fb_l18_libbson {
  meta:
    name = "libbson"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n1 = "libbson" ascii
    $m1 = "The parameter: %s, in function %s, cannot be NULL" ascii
    $m2 = "length < UINT32_MAX && alloc >= length + 1u" ascii
    $s1 = "bson_append_code_with_scope" ascii
    $s2 = "bson_append_decimal128" ascii
    $s3 = "bson_iter_visit_all" ascii
  condition:
    3 of them
}


rule fb_l18_libcbor {
  meta:
    name = "libcbor"
    license = "MIT"
    origin = "open-source"
  strings:
    $n1 = "libcbor.so" ascii
    $m1 = "Width: %dB, " ascii
    $m2 = "Indefinite, with %zu chunks:" ascii
    $m3 = "Definite, length %zuB" ascii
    $s1 = "cbor_int_get_width" ascii
    $s2 = "cbor_mark_negint" ascii
  condition:
    3 of them
}


rule fb_l18_libconfig_ext {
  meta:
    extends = "libconfig"
  strings:
    $m1 = "libconfig: memory allocation failure" ascii
    $m2 = "mismatched element type in array" ascii
    $m3 = "include file nesting too deep" ascii
    $s1 = "libconfig_set_fatal_error_func" ascii
    $s2 = "config_setting_lookup_const" ascii
  condition:
    3 of them
}


rule fb_l18_libcsv {
  meta:
    name = "libcsv"
    license = "LGPL-2.1"
    origin = "open-source"
  strings:
    $n1 = "libcsv.so" ascii
    $m1 = "invalid status code" ascii
    $m2 = "data size too large" ascii
    $m3 = "error parsing data while strict checking enabled" ascii
    $m4 = "memory exhausted while increasing buffer size" ascii
  condition:
    3 of them
}


rule fb_l18_lzfse {
  meta:
    name = "lzfse"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $m1 = "l_state < LZFSE_ENCODE_L_STATES" ascii
    $m2 = "m_state < LZFSE_ENCODE_M_STATES" ascii
    $m3 = "d_state < LZFSE_ENCODE_D_STATES" ascii
    $s1 = "lzfse_decode_scratch_size" ascii
    $s2 = "lzfse_encode_buffer" ascii
    $n1 = "liblzfse.so" ascii
  condition:
    3 of them
}


rule fb_l18_reiserfsprogs {
  meta:
    name = "reiserfsprogs"
    nameless = "true"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $m1 = "debugreiserfs: Failed to open the fs journal." ascii
    $m2 = "debugreiserfs: could not open corruption list file %s" ascii
    $m3 = "debugreiserfs: could not open badblock file %s" ascii
    $m4 = "The internal reiserfs tree has:" ascii
    $m5 = "The '%s' device with reiserfs has:" ascii
    $m6 = "block %lu is reiserfs super block" ascii
    $m7 = "block %lu is reiserfs internal node" ascii
    $s1 = "reiserfs_print_item" ascii
    $s2 = "reiserfs_bitmap_load" ascii
    $s3 = "reiserfs_search_by_key_4" ascii
  condition:
    5 of them
}


rule fb_l18_rocksdb {
  meta:
    name = "rocksdb"
    license = "GPL-2.0-only OR Apache-2.0"
    origin = "open-source"
  strings:
    $n1 = "RocksDB version: %s" ascii
    $m1 = "Sst file size mismatch: " ascii
    $m2 = "Missing sst file " ascii
    $m3 = "Empty SST file not kept" ascii
    $m4 = "Invalid blob offset" ascii
    $m5 = "Blob not found in cache" ascii
  condition:
    3 of them
}


rule fb_l18_simdjson {
  meta:
    name = "simdjson"
    license = "Apache-2.0 OR MIT"
    origin = "open-source"
  strings:
    $m1 = "SUCCESS: No error" ascii
    $m2 = "UNINITIALIZED: Uninitialized" ascii
    $m3 = "EMPTY: no JSON found" ascii
    $m4 = "Generic fallback implementation" ascii
    $s1 = "_ZN8simdjson8internal14digit_to_val32E" ascii
    $s2 = "_ZTVN8simdjson8fallback25dom_parser_implementationE" ascii
  condition:
    3 of them
}


rule fb_l18_tinycbor_ext {
  meta:
    extends = "tinycbor"
    nameless = "true"
  strings:
    $s1 = "cbor_value_begin_string_iteration" ascii
    $s2 = "cbor_value_get_text_string_chunk" ascii
    $s3 = "cbor_value_map_find_value" ascii
    $s4 = "cbor_value_enter_container" ascii
    $s5 = "cbor_value_leave_container" ascii
    $s6 = "cbor_value_get_int64_checked" ascii
    $s7 = "cbor_value_advance_fixed" ascii
    $s8 = "_cbor_value_decode_int64_internal" ascii
    $m1 = "conversion to JSON failed: key in object is an array or map" ascii
    $m2 = "conversion to JSON failed: open_memstream unavailable" ascii
  condition:
    5 of them
}


rule fb_l18_tinycdb {
  meta:
    name = "tinycdb"
    nameless = "true"
    license = "MIT"
    origin = "open-source"
  strings:
    $m1 = "invalid cdb file format" ascii
    $m2 = "invalid cdb hash table" ascii
    $m3 = "number of records: %u" ascii
    $m4 = "hash table distances:" ascii
    $s1 = "cdb_make_put" ascii
    $m5 = "unable to create %s" ascii
    $m6 = "unable to allocate %u bytes" ascii
    $m7 = "invalid database format" ascii
  condition:
    5 of them
}


rule fb_l18_tokyocabinet {
  meta:
    name = "tokyocabinet"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n1 = "libtokyocabinet.so" ascii
    $m1 = "tree && kbuf && ksiz >= 0" ascii
    $m2 = "array && anum >= 0" ascii
    $m3 = "list && index >= 0 && sp" ascii
    $s1 = "tcrandomdevfd" ascii
    $s2 = "tcxstrtomalloc" ascii
  condition:
    3 of them
}


rule fb_l18_yyjson {
  meta:
    name = "yyjson"
    license = "MIT"
    origin = "open-source"
  strings:
    $m1 = "no digit after exponent sign" ascii
    $m2 = "no low surrogate in string" ascii
    $m3 = "invalid escape in string" ascii
    $m4 = "hex number overflow" ascii
    $s1 = "yyjson_version" ascii
    $s2 = "yyjson_mut_doc_set_str_pool_size" ascii
  condition:
    3 of them
}


rule fb_l18_zopfli {
  meta:
    name = "zopfli"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n1 = "libzopfli.so" ascii
    $m1 = "i < lz77->size" ascii
    $m2 = "lz77->litlens[i] < 259" ascii
    $m3 = "s->lmc->length[lmcpos] == 1 && s->lmc->dist[lmcpos] == 0" ascii
    $s1 = "ZopfliBlockSplitLZ77" ascii
  condition:
    3 of them
}


rule fb_l18_zziplib {
  meta:
    name = "zziplib"
    nameless = "true"
    license = "LGPL-2.0-only"
    origin = "open-source"
  strings:
    $m1 = "Failed to open zip-file %s" ascii
    $m2 = "Failed to lseek zip-file %s" ascii
    $m3 = "zip-file %s too short" ascii
    $m4 = "zip-file central directory not found" ascii
    $m5 = "No such file found in zip-file %s" ascii
    $m6 = "Zipfile corrupted" ascii
    $s1 = "zzip_rewinddir" ascii
    $s2 = "zzip_readdir" ascii
    $s3 = "zzip_telldir" ascii
    $s4 = "zzip_seekdir" ascii
  condition:
    5 of them
}