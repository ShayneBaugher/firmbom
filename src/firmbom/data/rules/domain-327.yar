// firmbom YARA rules, lane 327: Wave 3 version depth: release versions for existing signatures (multimedia)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l327_libcdio_paranoia {
  meta:
    extends = "libcdio_paranoia"
    version = "(?P<version>10\\.2\\+[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /10\.2\+[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Using cdda library version: %s" ascii
    $s2 = "Using paranoia library version: %s" ascii
    $s3 = "cd-paranoia [options] <span> [outfile]" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l327_libextractor {
  meta:
    extends = "libextractor"
    version = "(?P<version>1\\.[0-9]+(?:\\.[0-9]+)?)"
  strings:
    $v = /1\.[0-9]+\x00+extract v%s/
    $s1 = "Extract metadata from files." ascii
    $s2 = "read data from file into memory and extract from memory" ascii
    $s3 = "do not use the default set of extractor plugins" ascii
    $s4 = "load an extractor plugin named LIBRARY" ascii
    $s5 = "Invoke with list of filenames to extract keywords form!" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l327_libgd {
  meta:
    extends = "libgd"
    version = "(?P<version>2\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /2\.[0-9]\.[0-9]{1,2}\x00/
    $s1 = "CREATOR: gd-jpeg v%s (using IJG JPEG v%d)," ascii
    $s2 = "gd-jpeg: warning: jpeg_read_header returns %d, expected %d" ascii
    $s3 = "gd-webp cannot get webp info" ascii
    $n1 = "libgd.so.3" ascii
  condition:
    $v and 2 of ($s*) and $n1
}


rule fb_l327_sbc {
  meta:
    extends = "sbc"
    version = "(?P<version>[12]\\.[0-9]+)"
  strings:
    $v = /[12]\.[0-9]\x00+SBC decoder utility ver/
    $s1 = "SBC decoder utility ver %s" ascii
    $s2 = "decoding %s with rate %d, %d subbands, %d bits, allocation method %s and mode %s" ascii
    $s3 = "sbcdec [options] file(s)" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l327_shairport_sync {
  meta:
    extends = "shairport_sync"
    version = "(?P<version>[34]\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[34]\.[0-9]\.[0-9]\x00+%v/
    $s1 = "could not establish a service on port %d -- program terminating. Is another instance of Shairport Sync running on this device?" ascii
    $s2 = "Shairport Sync only supports 16 or 32 bit input" ascii
    $s3 = "Error figuring out Shairport Sync's own IP number." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l327_spice_server {
  meta:
    extends = "spice_server"
    version = "(?P<version>0\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /0\.1[0-9]\.[0-9]+\x00+starting %s/
    $s1 = "%s:%u (%p): unexpected SPICE_MSGC_MIGRATE_END" ascii
    $s2 = "%s:%u (%p): warning: ignoring unexpected SPICE_MSGC_MAIN_ATTACH_CHANNELSduring migration" ascii
    $s3 = "Invalid surface in SPICE_IMAGE_TYPE_SURFACE" ascii
  condition:
    $v and 2 of ($s*)
}

