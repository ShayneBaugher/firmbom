// firmbom YARA rules, 10x10 lane 1001: wave 10: retries of unworked targets
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l1001_esp_who {
  meta:
    id = "yara:fb_l1001_esp_who"
    name = "esp-who"
    license = "Apache-2.0"
    origin = "open-source"
    cpe = "espressif:esp-who"
    upstream = "https://github.com/espressif/esp-who"
    version = "Version (?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v  = /Version [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $p  = "/esp-who/components/esp-face/" ascii
    $m1 = "Enrolled Face ID: %d" ascii
    $m2 = "%s DETECTED." ascii
    $m3 = "wakeNet3_v1_hilexin_6_0.97_0.95" ascii
    $m4 = "pNet_v0_mtcnn_6_0.98_0.96" ascii
  condition:
    $v and ($p or 2 of ($m*))
}


rule fb_l1001_mpeg2dec {
  meta:
    id = "yara:fb_l1001_mpeg2dec"
    extends = "libmpeg2"
    version = "libmpeg2-(?P<version>0\\.\\d+\\.\\d+) - by"
  strings:
    $v  = /libmpeg2-[0-9]+\.[0-9]+\.[0-9]+ - by/ ascii
    $m1 = "color conversion setup failed" ascii
    $m2 = " %dx%d chroma %dx%d fps %.*f maxBps %d vbv %d picture %dx%d display %dx%d pixel %dx%d" ascii
  condition:
    $v and 1 of ($m*)
}


rule fb_l1001_openipmi {
  meta:
    id = "yara:fb_l1001_openipmi"
    name = "OpenIPMI"
    license = "LGPL-2.1"
    origin = "open-source"
    cpe = "openipmi_project:openipmi"
    upstream = "https://github.com/cminyard/openipmi"
  strings:
    $s1 = "is a program that gives access to the OpenIPMI library from a command" ascii
    $s2 = "Encryption cannot be enabled unless authentication is also enabled." ascii
    $s3 = "type -? for usage info." ascii
    $s4 = "ipmi_smi_setup_con: Unable to allocate os handler" ascii
    $s5 = "Connection failed to port %d: %x" ascii
    $s6 = "Unable to create sol_conn. Error 0x%08x" ascii
  condition:
    2 of ($s*)
}


rule fb_l1001_savvycan {
  meta:
    id = "yara:fb_l1001_savvycan"
    name = "SavvyCAN"
    license = "MIT"
    origin = "open-source"
    upstream = "https://github.com/collin80/SavvyCAN"
  strings:
    $s1 = "Savvy CAN V" ascii
    $s2 = "ASCII Trace IXXAT SavvyCAN V" ascii
    $s3 = "SavvyCAN Exporter" ascii
    $s4 = "SavvyCAN Graphing" ascii
    $s5 = "SavvyCAN CAN Logger trace file" ascii
    $s6 = "api.savvycan.com" ascii
  condition:
    3 of ($s*)
}

rule fb_l1001_wolfboot {
  meta:
    id = "yara:fb_l1001_wolfboot"
    name = "wolfBoot"
    license = "GPL-3.0"
    origin = "open-source"
    cpe = "wolfssl:wolfboot"
    upstream = "https://github.com/wolfSSL/wolfBoot"
  strings:
    $s1 = "wolfBoot KeyTools (Compiled C version)" ascii
    $s2 = "Warning: wolfBoot must be built with IMAGE_HEADER_SIZE=%u or it will not find the firmware image." ascii
    $s3 = "Keystore file for wolfBoot, automatically generated. Do not edit." ascii
    $s4 = "Saving policy signature to %s" ascii
    $s5 = "Output image(s) successfully created." ascii
    $s6 = "Error: Image size %u (header %u + firmware %u) exceeds max %u (%s %u)" ascii
  condition:
    $s1 and 2 of ($s2, $s3, $s4, $s5, $s6)
}

