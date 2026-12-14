// firmbom YARA rules, lane 13: EVSE: payment, RFID / NFC and smart cards
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l13_emv_utils_src {
  meta:
    name = "emv-utils"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    id = "yara:fb_l13_emv_utils"
  strings:
    $s1 = "emv_tal_read_pse() failed; r=%d" ascii
    $s2 = "emv_oda_apply() failed; r=%d" ascii
    $s3 = "emv_tlv_sources_init_from_ctx() failed" ascii
    $s4 = "emv_tal_find_supported_apps() failed" ascii
    $s5 = "emv_dol_compute_data_length() failed" ascii
  condition:
    2 of ($s*)
}

rule fb_l13_openct_src {
  meta:
    name = "openct"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    id = "yara:fb_l13_openct"
  strings:
    $s1 = "OPENCT_SOCKETDIR" ascii
    $s2 = "Unknown OpenCT error %d" ascii
    $s3 = "usage: openct-control [-d] [-f configfile] command" ascii
    $s4 = "usage: openct-tool [-d] [-f configfile] [-r reader] command" ascii
  condition:
    2 of ($s*)
}

