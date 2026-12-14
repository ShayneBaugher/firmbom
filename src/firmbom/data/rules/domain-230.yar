// firmbom YARA rules, lane 230: Wave 2 round-1 retries: retry:Automotive Ethernet, time sync and AVB/T, retry:Boot, OTA update and trusted execution, retry:Hypervisors, separation kernels and cont, retry:IoT: RTOS kernels and embedded OSes, retry:IoT: edge runtimes, scripting and on-dev, retry:IoT: embedded web, device management and
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l230_xen_hypervisor {
  meta:
    id = "yara:fb_l230_xen"
    extends = "xen"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)-[0-9]+"
  strings:
    $v = /[0-9]\.[0-9]{1,2}\.[0-9]{1,2}-[0-9]{1,2}\x00/
    $s1 = "Xen version %d.%d%s (%s %s) (%s@%s) (%s) debug=%c  %s" ascii
    $s2 = "Walking Hypervisor VA 0x%lx on CPU%d via TTBR 0x%016lx" ascii
    $s3 = "Hypervisor Trap. HSR=0x%x EC=0x%x IL=%x Syndrome=0x%x" ascii
    $s4 = "GICv2: Cannot find a valid address for the hypervisor" ascii
  condition:
    $v and 2 of ($s*)
}
