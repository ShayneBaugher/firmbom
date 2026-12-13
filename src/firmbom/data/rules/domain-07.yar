// firmbom YARA rules, lane 07: Boot, OTA update and trusted execution
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l07_casync {
  meta:
    id = "yara:fb_l07_casync"
    name = "casync"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $s1 = "Selected chunk sizes: min=%lu..avg=%lu..max=%lu" ascii
    $s2 = "Average chunk size must be larger than minimum chunk size." ascii
    $s3 = "Maximum chunk size must be <= %zu." ascii
    $s4 = "'casync mount'" ascii
    $s5 = "--chunk-size=[MIN:]AVG[:MAX]" ascii
  condition:
    2 of them
}


rule fb_l07_dfu_util {
  meta:
    id = "yara:fb_l07_dfu_util"
    name = "dfu-util"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "dfu-util (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /dfu-util [0-9]+\.[0-9]+/ ascii
    $s1 = "Usage: dfu-util [options] ..." ascii
    $s2 = "List currently attached DFU capable devices" ascii
    $s3 = "Time to wait before reopening a device after detach" ascii
    $s4 = "Erase read protected device (requires \"force\")" ascii
    $s5 = "Add more DfuSe options separated with ':'" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l07_efibootmgr {
  meta:
    id = "yara:fb_l07_efibootmgr"
    name = "efibootmgr"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "efibootmgr version %s" ascii
    $s2 = "No BootOrder is set; firmware will attempt recovery" ascii
    $s3 = "%s mode does not support BootNext options." ascii
    $s4 = "Invalid BootNext value: %lX" ascii
    $s5 = "Create new variable bootnum and do not add to bootorder." ascii
  condition:
    3 of them
}


rule fb_l07_efivar {
  meta:
    id = "yara:fb_l07_efivar"
    name = "efivar"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $s1 = "efivar: invalid name \"%s\"" ascii
    $s2 = "efivar: could not parse variable name." ascii
    $s3 = "efivar: show variable: %m" ascii
    $s4 = "efi_variable_export_dmpstore" ascii
    $s5 = "efi_get_next_variable_name" ascii
    $s6 = "libefivar.so.0" ascii
  condition:
    3 of them
}

rule fb_l07_libubootenv {
  meta:
    id = "yara:fb_l07_libubootenv"
    name = "libubootenv"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $s1 = "/proc/device-tree/chosen/u-boot,env-config" ascii
    $s2 = "/var/lock/fw_printenv.lock" ascii
    $s3 = "libuboot_namespace_from_dt" ascii
    $s4 = "libuboot_read_config_ext" ascii
    $s5 = "libuboot_iterator" ascii
    $s6 = "libubootenv.so.0" ascii
  condition:
    3 of them
}


rule fb_l07_mender_client_version {
  meta:
    id = "yara:fb_l07_mender_client"
    extends = "mender_client"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00[0-9]+\.[0-9]+\.[0-9]+\x00/ ascii
    $s1 = "mender-auth integrates both the mender-auth daemon and commands for manually" ascii
    $s2 = "Both 'ArtifactVerifyKey' and 'ArtifactVerifyKeys' are set" ascii
    $s3 = "No Bootstrap Artifact found at: " ascii
    $s4 = "No PID found for mender-updated. The service is not running" ascii
    $s5 = "--version can not be combined with other commands and arguments" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l07_mfgtools_uuu {
  meta:
    id = "yara:fb_l07_mfgtools"
    name = "mfgtools"
    nameless = "true"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $v  = "uuu (Universal Update Utility) for nxp imx chips" ascii
    $s1 = "uuu [-d -m -v -bmap -no-bmap] -b[run]" ascii
    $s2 = "Enter shell mode. uuu.inputlog record all input commands" ascii
    $s3 = "you can use \"uuu uuu.inputlog\" next time to run all commands" ascii
    $s4 = "If it is zip, search uuu.auto in zip" ascii
    $s5 = "If it is path, search uuu.auto in dir" ascii
    $s6 = "show udev rule to avoid sudo each time" ascii
    $s7 = "List connected know devices" ascii
    $s8 = "1: put above udev run into /etc/udev/rules.d/70-uuu.rules" ascii
  condition:
    $v and 5 of ($s*)
}

rule fb_l07_optee_client_libteec {
  meta:
    id = "yara:fb_l07_optee_client"
    name = "optee-client"
    license = "BSD-2-Clause"
    origin = "open-source"
  strings:
    $s1 = "TEE_IOC_OPEN_SESSION failed" ascii
    $s2 = "TEE_IOC_INVOKE failed" ascii
    $s3 = "TEE_IOC_CANCEL: %s" ascii
    $s4 = "/dev/tee%zu" ascii
    $s5 = "optee-tz" ascii
  condition:
    3 of them
}


rule fb_l07_optee_client_supplicant {
  meta:
    id = "yara:fb_l07_optee_client"
    name = "optee-client"
    license = "BSD-2-Clause"
    origin = "open-source"
  strings:
    $s1 = "failed to find an OP-TEE supplicant device" ascii
    $s2 = "/usr/lib/tee-supplicant/plugins/" ascii
    $s3 = "/var/lib/optee-client/data/tee" ascii
    $s4 = "error tee_supp_fs_init: failed to create %s/" ascii
    $s5 = "TEE_IOC_SUPPL_RECV: %s" ascii
  condition:
    3 of them
}


rule fb_l07_ostree_version {
  meta:
    id = "yara:fb_l07_ostree"
    extends = "ostree"
    version = "libostree/(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /libostree\/[0-9]+\.[0-9]+/ ascii
    $s1 = "ostree_sysroot_deployment_set_pinned" ascii
    $s2 = "ostree_sysroot_origin_new_from_refspec" ascii
    $s3 = "ostree_repo_file_ensure_resolved" ascii
    $m1 = "Corrupted archive file; invalid rdev %u" ascii
    $m2 = "Invalid character '%d' in rev '%s'" ascii
  condition:
    $v and 2 of ($s*) and 1 of ($m*)
}


rule fb_l07_rauc {
  meta:
    id = "yara:fb_l07_rauc"
    name = "rauc"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    version = "rauc (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /rauc [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "de.pengutronix.rauc.Installer" ascii
    $s2 = "Failed to remove input artifact image after conversion" ascii
    $s3 = "RAUC_SLOT_STATUS_BUNDLE_VERSION_%d=%s" ascii
    $s4 = "Replaces the signature of an already signed bundle" ascii
    $s5 = "RAUC-Boot-ID: %s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l07_rauc_hawkbit_updater {
  meta:
    id = "yara:fb_l07_rauc_hawkbit_updater"
    name = "rauc-hawkbit-updater"
    license = "LGPL-2.1-only"
    origin = "open-source"
  strings:
    $s1 = "rauc-hawkbit-c-agent/1.0" ascii
    $s2 = "New software ready for download (Name: %s, Version: %s, Size: %lli bytes, URL: %s)" ascii
    $s3 = "hawkBit requested to skip download, not downloading yet%s." ascii
    $s4 = "hawkBit requested to skip installation, not invoking RAUC yet%s." ascii
    $s5 = "'hawkbit_config->bundle_download_location' should not be NULL" ascii
    $s6 = "Providing meta information to hawkbit server" ascii
  condition:
    3 of them
}


rule fb_l07_rkdeveloptool {
  meta:
    id = "yara:fb_l07_rkdeveloptool"
    name = "rkdeveloptool"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Reads or writes the storage of a rockchip device booted into the rockusb bootloader mode" ascii
    $s2 = "Trigger reboot into maskrom mode" ascii
    $s3 = "Write a new rockusb loader" ascii
    $s4 = "parse_loader failed!" ascii
    $s5 = "LOADERCOUNT=%d" ascii
    $s6 = "Usage: rkdeveloptool command [args]..." ascii
  condition:
    3 of them
}


rule fb_l07_sbsigntool {
  meta:
    id = "yara:fb_l07_sbsigntool"
    name = "sbsigntool"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Image was already signed; adding additional signature" ascii
    $s2 = "No signature table present" ascii
    $s3 = "Invalid PE header signature" ascii
    $s4 = "sbsigntools" ascii
    $s5 = "--detached         write a detached signature, instead of" ascii
  condition:
    3 of them
}


rule fb_l07_shim {
  meta:
    id = "yara:fb_l07_shim"
    name = "shim"
    license = "BSD-3-Clause"
    origin = "open-source"
    version = "\\$Version: (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\$Version: [0-9]+\.[0-9]+ \$/ ascii
    $s1 = "shim-has-nx-compat-set: " ascii
    $s2 = "maybe_mirror_one_mok_variable" ascii
    $s3 = "import_one_mok_state" ascii
    $s4 = "get_shim_nx_capability" ascii
    $s5 = "set_shim_nx_policy" ascii
    $s6 = "MokListTrustedRT" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l07_swtpm {
  meta:
    id = "yara:fb_l07_swtpm"
    name = "swtpm"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "TPM emulator with choice of interface." ascii
    $s2 = "TPM emulator version %d.%d.%d, Copyright (c) 2014-2022 IBM Corp. and others" ascii
    $s3 = "--tpmstate dir=<dir>|backend-uri=<uri>[,mode=0...][,lock]" ascii
    $s4 = "use an AES key for the encryption of the TPM's state" ascii
    $s5 = "SWTPM_NVRAM_StoreData" ascii
  condition:
    3 of them
}

rule fb_l07_tpm2_abrmd {
  meta:
    id = "yara:fb_l07_tpm2_abrmd"
    name = "tpm2-abrmd"
    license = "BSD-2-Clause"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00[0-9]+\.[0-9]+\.[0-9]+\x00/ ascii
    $s0 = "tpm2-abrmd version %s" ascii
    $s1 = "com.intel.tss2.Tabrmd" ascii
    $s2 = "Flush all objects and sessions from TPM on startup." ascii
    $s3 = "TCTI configuration string. See tpm2-abrmd (8) for search rules." ascii
    $s4 = "tss2-tabrmd_init-thread" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l07_tpm2_pkcs11 {
  meta:
    id = "yara:fb_l07_tpm2_pkcs11"
    name = "tpm2-pkcs11"
    license = "BSD-2-Clause"
    origin = "open-source"
  strings:
    $s1 = "%s/tpm2-pkcs11/%s" ascii
    $s2 = "Could not find or create a pkcs11 store" ascii
    $s3 = "Consider exporting TPM2_PKCS11_STORE to point to a valid store directory" ascii
    $s4 = "using TPM2_PKCS11_STORE=\"%s\"" ascii
    $s5 = "TPM2_PKCS11_OWNER_AUTH" ascii
    $s6 = "Backup DB exists at \"%s\" not overwriting. Refusing to run" ascii
  condition:
    3 of them
}
rule fb_l07_trusted_firmware_a {
  meta:
    id = "yara:fb_l07_trusted_firmware_a"
    name = "trusted-firmware-a"
    license = "BSD-3-Clause"
    origin = "open-source"
    nameless = "true"
    version = "v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\((debug|release)\\)"
  strings:
    $v  = /v[0-9]+\.[0-9]+\.[0-9]+\((debug|release)\):/ ascii
    $s1 = "(BL31: Preparing for EL3 exit to %s world" ascii
    $s2 = "(BL31: Initializing runtime services" ascii
    $s3 = "BL31: BL32 initialization failed" ascii
    $s4 = "bl31/bl31_context_mgmt.c" ascii
    $s5 = "bl31/interrupt_mgmt.c" ascii
    $s6 = "lib/psci/psci_suspend.c" ascii
    $s7 = "plat/common/plat_psci_common.c" ascii
    $s8 = "(PSCI Power Domain Map:" ascii
    $s9 = "bl31_prepare_next_image_entry" ascii
  condition:
    $v and 6 of ($s*)
}
