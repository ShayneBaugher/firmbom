// firmbom YARA rules, lane 125: Wave 1 embedded Linux userspace: connectivity, multimedia
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l125_snort3 {
  meta:
    name = "snort3"
    license = "GPL-2.0-only"
    origin = "open-source"
    cpe = "cisco:snort"
    nameless = "true"
  strings:
    $a1 = "Snort++ %s-%s\n" ascii
    $a2 = "%s  Snort exiting\n" ascii
    $a3 = "Cannot drop privileges - %s DAQ does not support unprivileged operation.\n" ascii
    $a4 = "Could not remove pid file %s: %s\n" ascii
    $a5 = "Reading network traffic from \"%s\" with snaplen = %u\n" ascii
    $a6 = "Snort BPF option: %s\n" ascii
    $a7 = "drop sdrop reject alert pass log" ascii
    $a8 = "can't initialize inspectors" ascii
  condition:
    5 of ($a*)
}
