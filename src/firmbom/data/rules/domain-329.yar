// firmbom YARA rules, lane 329: Wave 3 version depth: release versions for existing signatures (image, text)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l329_dateutils {
  meta:
    extends = "dateutils"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /\x00[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $s1 = "Report bugs to https://github.com/hroptatyr/dateutils/issues" ascii
    $s2 = "/usr/share/dateutils" ascii
    $s3 = "/usr/share/dateutils/locale" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l329_gnu_ed {
  meta:
    extends = "gnu_ed"
    version = "(?P<version>[0-9]+\\.[0-9]+(\\.[0-9]+)?)"
  strings:
    $v = /\x00[0-9]\.[0-9]{1,2}(\.[0-9]{1,2})?\x00/
    $s1 = "Report bugs to bug-ed@gnu.org" ascii
    $s2 = "Ed home page: http://www.gnu.org/software/ed/ed.html" ascii
    $s3 = "Copyright (C) 1994 Andrew L. Moore." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l329_html_xml_utils {
  meta:
    extends = "html_xml_utils"
    version = "(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v = /\x00[0-9]\.[0-9]{1,2}\x00/
    $s1 = "Version: %s %s" ascii
    $s2 = "html-xml-utils" ascii
    $s3 = "Usage: %s [-x] [-v] [--] elem|.class|elem.class [html-file]" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l329_libavif {
  meta:
    extends = "libavif"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /\x00[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $s1 = "Exceeded avifDecoder's imageCountLimit" ascii
    $s2 = "Exceeded avifIO's sizeHint, possibly truncated data" ascii
    $s3 = "Encoding of alpha plane failed" ascii
    $s4 = "[Strict] crop rect is out of the image's bounds" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l329_libexttextcat {
  meta:
    extends = "libexttextcat"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /\x00[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $s1 = "Failed to open fingerprint file '%s'" ascii
    $s2 = "Failed to open config file '%s'" ascii
    $s3 = "libexttextcat-2.0.so" ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l329_libheif {
  meta:
    extends = "libheif"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /\x00[0-9]\.[0-9]{2}\.[0-9]{1,2}\x00/
    $s1 = "./libheif/bitstream.cc" ascii
    $s2 = "./libheif/box.cc" ascii
    $s3 = "./libheif/file.cc" ascii
    $s4 = "./libheif/nclx.cc" ascii
    $s5 = "libheif/plugins" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l329_liblognorm {
  meta:
    extends = "liblognorm"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /\x00[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $s1 = "parser type missing in config: %s" ascii
    $s2 = "invalid field type '%s'" ascii
    $s3 = "alternative type needs array of parsers. Object: '%s', type is %s" ascii
    $s4 = "custom type '%s' does not yet exist, adding..." ascii
    $s5 = "liblognorm.so.5" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l329_ocrad {
  meta:
    extends = "ocrad"
    version = "(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v = /\x00[0-9]\.[0-9]{1,2}\x00/
    $s1 = "GNU Ocrad is an OCR (Optical Character Recognition) program based on a" ascii
    $s2 = "Ocrad home page: http://www.gnu.org/software/ocrad/ocrad.html" ascii
    $s3 = "# Ocr Results File. Created by GNU Ocrad version %s" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l329_openexr {
  meta:
    extends = "openexr"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /\x00[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $s1 = "exrinfo (OpenEXR) %s  https://openexr.com" ascii
    $s2 = "Copyright (c) Contributors to the OpenEXR Project" ascii
    $s3 = "https://github.com/AcademySoftwareFoundation/openexr/issues" ascii
  condition:
    $v and 2 of ($s*)
}
