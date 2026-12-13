// firmbom YARA rules, lane 08: Hypervisors, separation kernels and containers
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l08_acrn {
  meta:
    name = "acrn"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "/dev/acrn_hsm" ascii
    $s2 = "/dev/acrn_hvlog_cur_%d" ascii
    $s3 = "/var/log/acrnlog/acrnlog_cur" ascii
    $s4 = "/usr/share/acrn/conf" ascii
    $s5 = "[Output] capatured log files under /var/log/acrnlog/" ascii
  condition:
    2 of ($s*)
}


rule fb_l08_bao_hypervisor {
  meta:
    name = "bao-hypervisor"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Bao Hypervisor" ascii
    $s2 = "Can't allocate virtual address for Bao Image" ascii
    $s3 = "BAO WARNING: " ascii
  condition:
    2 of ($s*)
}


rule fb_l08_jailhouse {
  meta:
    name = "jailhouse"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Initializing Jailhouse hypervisor" ascii
    $s2 = "FATAL: Jailhouse triggered exception #" ascii
    $s3 = "jailhouse: Configuration revision mismatch" ascii
    $s4 = "Created Jailhouse cell" ascii
    $s5 = "Jailhouse management tool" ascii
  condition:
    3 of ($s*)
}

rule fb_l08_sel4 {
  meta:
    name = "seL4"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "seL4 failed assertion" ascii
    $s2 = "seL4 called fail at" ascii
    $s3 = "seL4 doesn't support this VFP subarchitecture" ascii
    $s4 = "libsel4 management of bootinfo is deprecated" ascii
    $s5 = "SchedContext_YieldTo: cannot seL4_SchedContext_YieldTo on self" ascii
  condition:
    2 of ($s*)
}

