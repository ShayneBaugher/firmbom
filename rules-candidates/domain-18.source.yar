// firmbom YARA rules, lane 18: IoT: storage, filesystems and serialisation
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l18_cmp_src {
  meta:
    name = "cmp"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Specified array length is too long (> 0xFFFFFFFF)" ascii
    $s2 = "Specified map length is too long (> 0xFFFFFFFF)" ascii
    $s3 = "Depth limit exceeded while skipping" ascii
    $s4 = "cmp_skip_obj" ascii
    $s5 = "cmp_read_ext" ascii
    $s6 = "cmp_init" ascii
  condition:
    3 of them
}


rule fb_l18_ezxml_src {
  meta:
    name = "ezxml"
    license = "MIT"
    origin = "open-source"
  strings:
    $m1 = "[error near line %d]: %s" ascii
    $m2 = "circular entity declaration &%s" ascii
    $m3 = "malformed <!ATTLIST" ascii
    $m4 = "markup outside of root element" ascii
    $s1 = "ezxml_parse_str" ascii
    $s2 = "ezxml_add_child" ascii
  condition:
    3 of them
}


rule fb_l18_tomlc99_src {
  meta:
    name = "tomlc99"
    nameless = "true"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "toml_parse_file" ascii
    $s2 = "toml_table_in" ascii
    $s3 = "toml_array_in" ascii
    $s4 = "toml_string_in" ascii
    $s5 = "toml_int_in" ascii
    $s6 = "toml_timestamp_in" ascii
    $s7 = "toml_double_in" ascii
    $s8 = "toml_key_exists" ascii
    $m1 = "cannot insert new entry into existing table" ascii
    $m2 = "empty table selector" ascii
    $m3 = "expect an escape char" ascii
    $m4 = "bad escape char" ascii
  condition:
    5 of them
}