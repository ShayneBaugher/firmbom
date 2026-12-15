// firmbom YARA rules, 10x10 lane 0602: wave 6: industrial/OT, building, energy and automotive stacks
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0602_openhpi {
  meta:
    name = "openhpi"
    license = "BSD-3-Clause"
    origin = "open-source"
    cpe = "openhpi:openhpi"
    version = "(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v = /[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00%s:%d: Starting OpenHPI %s\./
    $s1 = "OPENHPI_DAEMON_BIND_ADDRESS" ascii
    $s2 = "OPENHPI_CONF = %s." ascii
    $s3 = "There is another active OpenHPI daemon." ascii
  condition:
    $v and 2 of ($s*)
}
