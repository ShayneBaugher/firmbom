// firmbom YARA rules, lane 16: IoT: RTOS kernels and embedded OSes
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l16_contiki_ng {
  meta:
    name = "contiki-ng"
    license = "BSD-3-Clause"
    origin = "open-source"
    id = "yara:fb_l16_contiki_ng"
  strings:
    $s1 = "This is a constrained server (Contiki-NG)" ascii
    $s2 = "Contiki-NG LWM2M" ascii
    $s3 = "Contiki-NG-" ascii
  condition:
    2 of ($s*)
}
rule fb_l16_tock {
  meta:
    name = "tock"
    license = "Apache-2.0 OR MIT"
    origin = "open-source"
    id = "yara:fb_l16_tock"
  strings:
    $n1 = "TOCK_DEBUG(" ascii
    $s1 = "Process is incompatible with the kernel. Running: " ascii
    $s2 = "Process did not provide a TBF kernel version header" ascii
    $s3 = "Error in kernel. Likely a bug." ascii
    $s4 = "Attempted to re-enter a grant region." ascii
    $s5 = "Grants finalized. Cannot create a new grant." ascii
  condition:
    $n1 and 2 of ($s*)
}

