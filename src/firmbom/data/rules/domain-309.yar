// firmbom YARA rules, lane 309: Wave 3 version depth: release versions for existing signatures (crypto, system)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l309_atf {
  meta:
    extends = "atf"
    nameless = "true"
    version = "v(?P<version>[0-9]+\\.[0-9]+)\\((?:debug|release)\\)"
  strings:
    $v  = /v[0-9]+\.[0-9]+\((debug|release)\):/
    $s1 = "BL31: Preparing for EL3 exit to %s world" ascii
    $s2 = "BL31: Initializing runtime services" ascii
    $s3 = "BL31: Initializing BL32" ascii
    $s4 = "BL31: BL32 initialization failed" ascii
    $s5 = "BL31: Platform setup done" ascii
    $s6 = "BL31: Found U-Boot DTB at %p, model: %s" ascii
    $s7 = "BL31: %s" ascii
  condition:
    $v and 5 of ($s*)
}

rule fb_l309_auc {
  meta:
    extends = "auc"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+-[0-9]+)\\x00-h\\x00--help\\x00%s: Attended sysUpgrade CLI client"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+-[0-9]+\x00-h\x00--help\x00%s: Attended sysUpgrade CLI client/
    $s1 = "No packagelist received" ascii
    $s2 = "new package %s%s%s cannot be found in remote list!" ascii
    $s3 = "Usage: auc [-b <branch>] [-B <ver>]" ascii
    $s4 = "use specific release version" ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l309_libksba {
  meta:
    extends = "libksba"
    version = "This is Libksba (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /This is Libksba [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "ksba: ber-decoder: node `%s': %s" ascii
    $s2 = "ksba:%s: CMS version is not 0 but %d" ascii
    $s3 = "ksba:%s: error parsing serialno" ascii
    $s4 = "BUG: ksba_cert_ref for NULL" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l309_pkcs11_helper {
  meta:
    extends = "pkcs11_helper"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+PKCS#11: pkcs11h_registerProvider entry version"
  strings:
    $v  = /\x00[0-9]+\.[0-9]+\.[0-9]+\x00+PKCS#11: pkcs11h_registerProvider entry version/
    $s1 = "PKCS#11: Bad PKCS#11 C_FindObjects implementation detected, workaround applied" ascii
    $s2 = "PKCS#11: Calling token_prompt hook for '%s'" ascii
    $s3 = "PKCS#11: Using cached session" ascii
    $s4 = "PKCS#11: Creating a new session" ascii
    $s5 = "PKCS#11: Cannot get slot list for provider '%s' rv=%lu-'%s'" ascii
    $s6 = "PKCS#11: Calling key_prompt hook denied because of prompt mask" ascii
  condition:
    $v and 3 of ($s*)
}

rule fb_l309_softhsm {
  meta:
    extends = "softhsm"
    version = "libsofthsm2\\.so\\x00+(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00"
  strings:
    $v  = /libsofthsm2\.so\x00+[0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "The token (%s) has been deleted." ascii
    $s2 = "ERROR: Please verify that the SoftHSM configuration is correct." ascii
    $s3 = "Failed to load the SoftHSM configuration" ascii
    $s4 = "ERROR: Could not load the SoftHSM configuration." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l309_tpm2_tools {
  meta:
    extends = "tpm2_tools"
    version = "(?P<version>[0-9]+\\.[0-9]+)\\x00*tool=\\\"%s\\\" version=\\\"%s\\\""
  strings:
    $v  = /\x00[0-9]+\.[0-9]+\x00+tool=/
    $s1 = "tool=\"%s\" version=\"%s\" tctis=\"libtss2-tctildr\" tcti-default=%s" ascii
    $s2 = "Specify [ -v | --version ], [-h | --help] or one of the following tool names:" ascii
    $s3 = "%s: tool doesn't support the TCTI option" ascii
    $s4 = "Unknown help argument, got: \"%s\"" ascii
    $s5 = "tools/tpm2_tool.c" ascii
  condition:
    $v and 2 of ($s*)
}
