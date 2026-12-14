// firmbom YARA rules, lane 06: Automotive Ethernet, time sync and AVB/TSN
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l06_gptp {
  meta:
    name = "gptp"
    nameless = "true"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "Calculated local to system clock rate difference" ascii
    $s2 = "Successful PDelay Req timestamp, %u,%u" ascii
    $s3 = "PDELAY_INTERVAL_TIMEOUT_EXPIRES occured" ascii
    $s4 = "SYNC_INTERVAL_TIMEOUT_EXPIRES occured" ascii
    $s5 = "***Sync Timeout Expired - Becoming Master: %d" ascii
    $s6 = "Received POWERUP/INITIALIZE event" ascii
    $s7 = "Received FAULT_DETECTED event" ascii
    $s8 = "PDelay Response Followup is NULL!" ascii
  condition:
    5 of ($s*)
}

rule fb_l06_mrpd {
  meta:
    name = "mrpd"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "usage: mrpd [-hdlmvsp] -i interface-name" ascii
    $s2 = "only one interface per daemon is supported" ascii
    $s3 = "mmrp_enable failed" ascii
    $s4 = "msrp_enable failed" ascii
    $s5 = "mvrp_enable failed" ascii
    $s6 = "Error starting. Run as sudo?" ascii
  condition:
    2 of them
}

