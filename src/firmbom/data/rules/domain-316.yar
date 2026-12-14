// firmbom YARA rules, lane 316: Wave 3 version depth: release versions for existing signatures (system)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l316_spi_tools {
  meta:
    extends = "spi_tools"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+\x00{1,8}%s - %s/
    $s1 = "use the given spi-dev character device." ascii
    $s2 = "use the selected spi mode:" ascii
    $s3 = "usage: %s options..." ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l316_spirv_tools {
  meta:
    extends = "spirv_tools"
    version = "SPIRV-Tools v(?P<version>[0-9]{4}\\.[0-9]+) "
  strings:
    $v = /SPIRV-Tools v[0-9]{4}\.[0-9]+ /
    $s1 = "error: unrecognized option: %s" ascii
    $s2 = "error: More than one input file specified" ascii
    $s3 = "SPIRV-Tools" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l316_squashfs_tools_ng {
  meta:
    extends = "squashfs_tools_ng"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+\x00{1,8}squashfs-tools-ng/
    $s1 = "Print version information and exit." ascii
    $s2 = "wrong squashfs version in super block" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l316_sysstat {
  meta:
    extends = "sysstat"
    version = "(?P<version>[0-9]{1,2}\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]{1,2}\.[0-9]+\.[0-9]+\x00{1,4}\(C\) Sebastien Godard/
    $s1 = "sysstat version %s" ascii
    $s2 = "(C) Sebastien Godard (sysstat <at> orange.fr)" ascii
    $s3 = "sysstat.ioconf" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l316_telepathy_glib {
  meta:
    extends = "telepathy_glib"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+\x00{1,4}started version %s \(telepathy-glib version %s\)/
    $s1 = "TpAccount was removed" ascii
    $s2 = "%s: Error preparing connection: %s" ascii
    $s3 = "%s: Failed to create a new TpConnection: %s" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l316_tesseract_lib {
  meta:
    extends = "tesseract_ocr"
    version = "content='tesseract (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)'"
  strings:
    $v = "<meta name='ocr-system' content='tesseract " ascii
    $s1 = "Thresholding method: 0 = Otsu, 1 = LeptonicaOtsu, 2 = Sauvola" ascii
    $s2 = "This parameter is used by the LeptonicaOtsu thresholding method" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l316_thermald {
  meta:
    extends = "thermald"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+[\x00\x0a]{1,4}You must be root to run thermald!/
    $s1 = "You must be root to run thermald!" ascii
    $s2 = "An instance of thermald is already running, exiting ..." ascii
    $s3 = "Print thermald version and exit" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l316_tomcat_native {
  meta:
    extends = "tomcat_native"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+\x00{1,4}Pool must not be zero/
    $s1 = "fipsModeSet is not supported in Tomcat Native 2.x onwards." ascii
    $s2 = "Cannot find org/apache/tomcat/jni/Error class" ascii
    $s3 = "Could not create SSL_CONF context" ascii
  condition:
    $v and 1 of ($s*)
}
rule fb_l316_uhubctl {
  meta:
    extends = "uhubctl"
    version = "(?P<version>2\\.[0-9]+\\.[0-9]+)-[0-9]+"
  strings:
    $v = /2\.[0-9]+\.[0-9]+-[0-9]+\x00.{0,24}uhubctl: utility/s
    $s1 = "uhubctl: utility to control USB port power for smart hubs." ascii
    $s2 = "Send bugs and requests to: https://github.com/mvp/uhubctl" ascii
    $s3 = "--version,  -v - print program version." ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l316_vectorscan {
  meta:
    extends = "vectorscan"
    nameless = "true"
    version = "(?P<version>5\\.4\\.(?:[3-9]|[0-9][0-9]+)|5\\.(?:[5-9]|[0-9][0-9]+)\\.[0-9]+|[6-9]\\.[0-9]+\\.[0-9]+) 20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]"
  strings:
    $v = /(5\.4\.(3|[4-9]|[0-9][0-9]+)|5\.(5|[6-9]|[0-9][0-9]+)\.[0-9]+|[6-9]\.[0-9]+\.[0-9]+) 20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]/
    $s1 = "Pattern matches empty buffer; use HS_FLAG_ALLOWEMPTY to enable support." ascii
    $s2 = "Expression is anchored and cannot satisfy min_offset=" ascii
    $s3 = "Two named subpatterns use the name '" ascii
    $s4 = "Pattern length exceeds limit." ascii
    $s5 = "Number of patterns too large" ascii
    $s6 = "Invalid parameter: expressions is NULL" ascii
    $s7 = "Error compiling expression." ascii
    $s8 = "Expression is not valid UTF-8." ascii
    $s9 = "Pattern can never match." ascii
  condition:
    $v and 5 of ($s*)
}
