// firmbom YARA rules, lane 312: Wave 3 version depth: release versions for existing signatures (system)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l312_iio_sensor_proxy {
  meta:
    extends = "iio_sensor_proxy"
    version = "Starting iio-sensor-proxy version (?P<version>[0-9]+\\.[0-9]+(?:\\.[0-9]+)?)"
  strings:
    $v  = "Starting iio-sensor-proxy version " ascii
    $s1 = "iio-sensor-proxy is already running, or it cannot own its D-Bus name. Verify installation." ascii
    $s2 = "reports an invalid number of switches. Was iio-sensor-proxy compiled" ascii
    $s3 = "Replace the running instance of iio-sensor-proxy" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l312_intel_lpmd {
  meta:
    extends = "intel_lpmd"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)$"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]/
    $s1 = "Fail on connecting lpmd: %s" ascii
    $s2 = "intel_lpmd_control: missing control command" ascii
    $s3 = "/var/run/intel_lpmd" ascii
    $s4 = "org.freedesktop.intel_lpmd" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l312_iozone {
  meta:
    extends = "iozone"
    version = "(?<!Libbif )Version \\$Revision: (?P<version>[0-9]+\\.[0-9]+(?:\\.[0-9]+)?) \\$"
  strings:
    $v  = /Version \$Revision: [0-9]+\.[0-9]+(\.[0-9]+)? \$/
    $s1 = "Usage: For usage information type iozone -h" ascii
    $s2 = "The top row is records sizes, the left column is file sizes" ascii
    $s3 = "Throughput report Y-axis is type of test X-axis is number of" ascii
    $s4 = "exiting iozone" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l312_jemalloc {
  meta:
    extends = "jemalloc"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)-[0-9]+-g[0-9a-f]{7,40}"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-g[0-9a-f]{7,40}/
    $s1 = "<jemalloc>: Malformed conf string" ascii
    $s2 = "<jemalloc>: Conf string ends with comma" ascii
    $s3 = "<jemalloc>: error in background thread creation for arena" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l312_lcdproc {
  meta:
    extends = "lcdproc"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)$"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]/
    $s1 = "LCDd - LCDproc Server Daemon, %s" ascii
    $s2 = "LCDd %s, LCDproc Protocol %s" ascii
    $s3 = "LCDd version %s starting" ascii
    $s4 = "Driver [%.40s] is of an incompatible version" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l312_libcpuid {
  meta:
    extends = "libcpuid"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)$"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]/
    $s1 = "libcpuid.so.18" ascii
    $s2 = "Writing raw CPUID dump to '%s'" ascii
    $s3 = "Recognized version '%s' from raw dump" ascii
  condition:
    $v and 2 of ($s*)
}

