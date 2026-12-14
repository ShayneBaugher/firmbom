// firmbom YARA rules, lane 328: Wave 3 version depth: release versions for existing signatures (multimedia, audio, image)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l328_faac_lib {
  meta:
    extends = "faac"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\W{0,4}FAAC - Freeware Advanced Audio Coder"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+[\x00-\x20]{0,4}FAAC - Freeware Advanced Audio Coder/ ascii
    $s1 = "FAAC - Freeware Advanced Audio Coder" ascii
    $s2 = "Huffman escape value out of range: %d" ascii
    $s3 = "output buffer too small" ascii
    $s4 = "input sample count too large" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l328_gdk_pixbuf_csource {
  meta:
    extends = "gdk_pixbuf"
    version = "%s version \\W{0,8}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /%s version [\x00-\x20]{0,8}[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $n1 = "gdk-pixbuf-csource-3.0" ascii
    $n2 = "print version informations" ascii
    $n3 = "Usage: %s [options] [image]" ascii
  condition:
    $v and 2 of ($n*)
}


rule fb_l328_id3lib_tools {
  meta:
    extends = "id3lib"
    version = "(?P<version>3\\.8\\.[0-9]+)\\W{0,20}id3[a-z]{2,7}"
  strings:
    $v  = /3\.8\.[0-9]+[\x00-\x20]{0,20}id3[a-z]{2,7}/ ascii
    $s0 = "ID3LIB_FULL_NAME" ascii nocase
    $s1 = "Converts between id3v1 and id3v2 tags of an mp3 file." ascii
    $s2 = "Turn on warnings (for debugging) (default=off)" ascii
    $s3 = "Render only the id3v2 tag (default=off)" ascii
    $s4 = "libid3-3.8.so.3" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l328_jasper_tools {
  meta:
    extends = "jasper"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\W{0,4}(?:JasPer Transcoder|Image Information Utility|Image Comparison Utility) \\(Version %s\\)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+[\x00-\x20]{0,4}(JasPer Transcoder|Image Information Utility|Image Comparison Utility) \(Version %s\)/ ascii
    $s1 = "cannot initialize JasPer library" ascii
    $s2 = "For information about the JasPer project, see:" ascii
    $s3 = "For online documentation on the JasPer software, see:" ascii
    $s4 = "https://jasper-software.github.io/jasper-manual" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l328_libcddb {
  meta:
    extends = "libcddb"
    version = "libcddb\\W{1,12}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /libcddb[\x00-\x20]{1,12}[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "libcddb: error: %s" ascii
    $s2 = "invalid character set or unsupported conversion" ascii
    $s3 = "POST %s HTTP/1.0" ascii
    $s4 = "/freedb_search.php" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l328_liblo_osc_tools {
  meta:
    extends = "liblo"
    version = "(?P<version>0\\.[0-9]+(?:\\.[0-9]+)?)\\W{0,4}osc(?:dump|send) version"
  strings:
    $v  = /0\.[0-9]+[\x00-\x20]{0,4}osc(dump|send) version %s/ ascii
    $s1 = "liblo server error %d in path %s: %s" ascii
    $s2 = "url     : specifies the server parameters using a liblo URL." ascii
    $s3 = "Usage: oscdump [-L] [-r] <port>" ascii
    $s4 = "liblo.so.7" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l328_opus_tools_opusdec {
  meta:
    extends = "opus_tools"
    version = "(?P<version>0\\.[0-9]+(?:\\.[0-9]+)?)\\W{0,8}opus-tools"
  strings:
    $v  = /0\.[0-9]+[\x00-\x20]{0,8}opus-tools/ ascii
    $s1 = "opusdec %s %s (using %s)" ascii
    $s2 = "Decode audio in Opus format to Wave or raw PCM" ascii
    $s3 = "Show version information" ascii
    $s4 = "opus-tools" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l328_snapcast {
  meta:
    extends = "snapcast"
    version = "Snapserver\\W{0,20}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Snapserver[\x00-\x20]{1,16}[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $n1 = "Snapserver terminated." ascii
    $n2 = "Snapcast Default Page" ascii
    $n3 = "SnapStreamProtocolVersion" ascii
    $n4 = "This webserver is a websocket endpoint for control clients" ascii
  condition:
    $v and 2 of ($n*)
}

rule fb_l328_tinyalsa_tinymix {
  meta:
    extends = "tinyalsa"
    version = "tinymix version (?P<version>[0-9]+\\.[0-9]+) \\(tinyalsa version"
  strings:
    $v  = /tinymix version [0-9]+\.[0-9]+ \(tinyalsa version %s\)/ ascii
    $s1 = "usage: tinymix [options] <command>" ascii
    $s2 = "-v, --version            : prints this version of tinymix and exits" ascii
    $s3 = "libtinyalsa.so.2" ascii
  condition:
    $v and 2 of ($s*)
}

