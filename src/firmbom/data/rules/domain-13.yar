// firmbom YARA rules, lane 13: EVSE: payment, RFID / NFC and smart cards
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l13_acsccid_ver {
  meta:
    extends = "acsccid"
    origin = "open-source"
    id = "yara:fb_l13_acsccid"
    version = "Driver version: (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Driver version: [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "ifdACSDriverOptions" ascii
    $s2 = "ifdACR38CardVoltage" ascii
    $s3 = "ifdACR38CardType" ascii
    $s4 = "ACR1222U_V402" ascii
    $s5 = "ifd-acsccid.bundle" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l13_libfreefare {
  meta:
    name = "libfreefare"
    license = "LGPL-3.0-or-later"
    origin = "open-source"
    id = "yara:fb_l13_libfreefare"
  strings:
    $s1 = "mifare_cryto_preprocess_data" ascii
    $s2 = "mifare_classic_nfcforum_public_key_a" ascii
    $s3 = "is_mifare_ultralightc_on_reader" ascii
    $s4 = "freefare_get_tag_friendly_name" ascii
    $s5 = "mifare_desfire_error_lookup" ascii
    $s6 = "libfreefare.so.0" ascii
    $m1 = "No room for CMAC!" ascii
    $m2 = "Unknown communication settings" ascii
  condition:
    2 of ($m*) and 1 of ($s*)
}


rule fb_l13_libnfc {
  meta:
    name = "libnfc"
    license = "LGPL-3.0-or-later"
    origin = "open-source"
    id = "yara:fb_l13_libnfc"
  strings:
    $s1 = "libnfc.driver.acr122_usb" ascii
    $s2 = "libnfc.chip.pn53x" ascii
    $s3 = "LIBNFC_DEFAULT_DEVICE" ascii
    $s4 = "/etc/nfc/libnfc.conf" ascii
    $s5 = "libnfc.driver.arygon" ascii
    $s6 = "libnfc.driver.pn532_uart" ascii
  condition:
    3 of ($s*)
}


rule fb_l13_libosdp {
  meta:
    name = "libosdp"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l13_libosdp"
  strings:
    $s1 = "CP Setup complete; LibOSDP-%s %s NumPDs:%d" ascii
    $s2 = "PD Setup complete; LibOSDP-%s %s" ascii
    $s3 = "A graceful teardown of libosdp ctx is required for a complete trace file" ascii
    $s4 = "Failed to allocate osdp_pd context" ascii
    $s5 = "Get LibOSDP source info string" ascii
  condition:
    2 of ($s*)
}
rule fb_l13_mfcuk {
  meta:
    name = "mfcuk"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    id = "yara:fb_l13_mfcuk"
  strings:
    $s1 = "Mifare Classic DarkSide Key Recovery Tool" ascii
    $s2 = "/usr/share/mfcuk/mfcuk_tmpl_skgt.mfd" ascii
    $s3 = "/usr/share/mfcuk/mfcuk_tmpl_ratb.mfd" ascii
    $s4 = "/usr/share/mfcuk/mfcuk_tmpl_oyster.mfd" ascii
    $s5 = "mifare_ext.dmp - load input extended dump" ascii
  condition:
    2 of ($s*)
}


rule fb_l13_mfoc {
  meta:
    name = "mfoc"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    id = "yara:fb_l13_mfoc"
  strings:
    $s1 = "This is mfoc version %s." ascii
    $s2 = "Auth with all sectors succeeded, dumping keys to a file!" ascii
    $s3 = "Card is not vulnerable to nested attack" ascii
    $s4 = "Data read with Key A revealed Key B" ascii
    $s5 = "Usage: mfoc [-h] [-k key] [-f file]" ascii
  condition:
    3 of ($s*)
}

