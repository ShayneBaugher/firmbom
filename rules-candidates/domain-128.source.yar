// firmbom YARA rules, lane 128: Wave 1 embedded Linux userspace: admin, benchmark, kernel, test
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l128_fluentbit {
  meta:
    name = "Fluent Bit"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l128_fluentbit"
  strings:
    $s1 = "[engine] failed to immediately re-schedule retry=%p " ascii
    $s2 = "[engine] re-scheduled retry=%p for task %i" ascii
    $s3 = "[engine] invalid event type %i for input handler" ascii
    $s4 = "run Fluent Bit in background mode" ascii
    $s5 = "[engine] flush chunk '%s' succeeded at retry %i: " ascii
  condition:
    3 of them
}

rule fb_l128_spidev_test {
  meta:
    name = "spidev-test"
    license = "GPL-2.0-only"
    origin = "open-source"
    id = "yara:fb_l128_spidev_test"
  strings:
    $s1 = "device to use (default /dev/spidev1.1)" ascii
    $s2 = "not all bytes written to output file" ascii
    $s3 = "can't send spi message" ascii
    $s4 = "could not open output file" ascii
    $s5 = "malformed input string" ascii
  condition:
    3 of them
}