// firmbom YARA rules, lane 128: Wave 1 embedded Linux userspace: admin, benchmark, kernel, test
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l128_bottom {
  meta:
    name = "bottom"
    license = "MIT"
    origin = "open-source"
    version = "bottom(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)Clement"
    id = "yara:fb_l128_bottom"
  strings:
    $v  = /bottom[0-9]+\.[0-9]+\.[0-9]+Clement Tsang/
    $s1 = "Warning: bottom is not being output to a terminal. Things might not work properly." ascii
    $s2 = "# This is a default config file for bottom." ascii
    $s3 = "Defaults to showing the process widget in tree mode." ascii
    $s4 = "Toggle between showing the full command or just the process names" ascii
    $s5 = "Supported search types:" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l128_bpftool {
  meta:
    name = "bpftool"
    license = "GPL-2.0-only"
    origin = "open-source"
    id = "yara:fb_l128_bpftool"
  strings:
    $s1 = "bpftool prog profile command is not supported. Please build bpftool with clang >= 10.0.0" ascii
    $s2 = "struct_ops requires kernel CONFIG_DEBUG_INFO_BTF=y" ascii
    $s3 = "failed to create json writer for btf. falling back to plain output" ascii
    $s4 = "Usage: %s [OPTIONS] OBJECT { COMMAND | help }" ascii
    $s5 = "OBJECT := { prog | map | link | cgroup | perf | net | feature | btf | gen | struct_ops | iter }" ascii
  condition:
    3 of them
}

rule fb_l128_cmocka {
  meta:
    name = "cmocka"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l128_cmocka"
  strings:
    $s1 = "Test failed with exception: %s(%d)" ascii
    $s2 = "ERROR: %s leaked %zu block(s)" ascii
    $s3 = "Guard block of %p size=%zu is corrupt" ascii
    $s4 = "There were no previously returned mock values for this test." ascii
    $s5 = "Expected call to %s but received called() in %s" ascii
    $s6 = "CMOCKA_MESSAGE_OUTPUT" ascii
  condition:
    3 of them
}

rule fb_l128_cpupower {
  meta:
    name = "cpupower"
    license = "GPL-2.0-only"
    origin = "open-source"
    id = "yara:fb_l128_cpupower"
  strings:
    $s1 = "Use 'cpupower help <command>' for getting help for above commands." ascii
    $s2 = "cpupower set operation was not performed on them" ascii
    $s3 = "no or unknown cpufreq driver is active on this CPU" ascii
    $s4 = "Report errors and bugs to %s, please." ascii
    $s5 = "available cpufreq governors: " ascii
  condition:
    3 of them
}

rule fb_l128_earlyoom {
  meta:
    name = "earlyoom"
    license = "MIT"
    origin = "open-source"
    version = "earlyoom v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    id = "yara:fb_l128_earlyoom"
  strings:
    $v  = /earlyoom v[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Low memory! Killing process %d %s" ascii
    $s2 = "memory situation has recovered while selecting victim" ascii
    $s3 = "Could not set oom_score_adj: %s. Continuing anyway" ascii
    $s4 = "low memory! at or below SIGKILL limits: mem %5.2lf%%, swap %5.2lf%%" ascii
    $s5 = "Do you use hidpid? See https://github.com/rfjakob/earlyoom/wiki/proc-hidepid" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l128_evtest {
  meta:
    name = "evtest"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    id = "yara:fb_l128_evtest"
  strings:
    $s1 = "evtest: can't get version" ascii
    $s2 = "Select the device event number [0-%d]: " ascii
    $s3 = "No device specified, trying to scan all of %s/%s*" ascii
    $s4 = "No events are available to evtest while the" ascii
    $s5 = "Unrecognised key name: %s" ascii
  condition:
    3 of them
}

rule fb_l128_gkrellmd {
  meta:
    name = "gkrellmd"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    id = "yara:fb_l128_gkrellmd"
  strings:
    $s1 = "Starting GKrellM Daemon %d.%d.%d" ascii
    $s2 = "Write on closed pipe to host %s" ascii
    $s3 = "Connection not allowed from %s" ascii
    $s4 = "Too many clients, rejecting %s" ascii
    $s5 = "Bad connect line from %s: %s" ascii
    $s6 = "gkrellmd: %s forgot to gkrellmd_set_serve_name()" ascii
  condition:
    3 of them
}

rule fb_l128_ipmitool {
  meta:
    name = "ipmitool"
    license = "BSD-3-Clause"
    origin = "open-source"
    cpe = "ipmitool_project:ipmitool"
    id = "yara:fb_l128_ipmitool"
  strings:
    $s1 = "Print built-in FRU and scan SDR for FRU locators" ascii
    $s2 = "Dumping Sensor Data Repository to '%s'" ascii
    $s3 = "ipmitool: ipmi_sdr_get_record() failed" ascii
    $s4 = "Unable to open SDR cache %s for reading" ascii
    $s5 = "Print Sensor Data Repository entries and readings" ascii
  condition:
    3 of them
}

rule fb_l128_libbpf {
  meta:
    name = "libbpf"
    license = "BSD-2-Clause"
    origin = "open-source"
    id = "yara:fb_l128_libbpf"
  strings:
    $s1 = "libbpf: -- BEGIN BTF LOAD LOG ---" ascii
    $s2 = "libbpf: failed to dup FD %d to FD > 2: %d" ascii
    $s3 = "libbpf: Invalid BTF.ext magic:%x" ascii
    $s4 = "libbpf: Unsupported BTF_KIND:%u" ascii
  condition:
    3 of them
}

rule fb_l128_libpfm {
  meta:
    name = "libpfm"
    license = "MIT"
    origin = "open-source"
    id = "yara:fb_l128_libpfm"
  strings:
    $s1 = "pfmlib_check_struct: user size too small %zu" ascii
    $s2 = "PMU %s does not support PFM_OS_NONE" ascii
    $s3 = "pfmlib not initialized" ascii
    $s4 = "warning: mismatch attr struct size user=%d libpfm=%zu" ascii
    $s5 = "LIBPFM_DISABLED_PMUS" ascii
    $s6 = "LIBPFM_FORCE_PMU" ascii
    $s7 = "pfmlib_perf_event_encode" ascii
  condition:
    3 of ($s*)
}

rule fb_l128_mbw {
  meta:
    name = "mbw"
    license = "MIT"
    origin = "open-source"
    id = "yara:fb_l128_mbw"
  strings:
    $s1 = "Usage: mbw [options] array_size_in_MiB" ascii
    $s2 = "'Bandwidth' is amount of data copied over the time this operation took." ascii
    $s3 = "Using %lld bytes as blocks for memcpy block copy test." ascii
    $s4 = "Long uses %d bytes. " ascii
    $s5 = "Error: nr_loops can be zero if only one test selected!" ascii
    $s6 = "Method: MCBLOCK" ascii
  condition:
    3 of them
}

rule fb_l128_memtester {
  meta:
    name = "memtester"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "memtester version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\("
    id = "yara:fb_l128_memtester"
  strings:
    $v  = /memtester version [0-9]+\.[0-9]+\.[0-9]+ \(/
    $s1 = "Continuing with unlocked memory; testing will be slower and less reliable." ascii
    $s2 = "FAILURE: possible bad address line at physical address 0x%016lx." ascii
    $s3 = "can not mmap non-char device %s" ascii
    $s4 = "failed to parse number of loops" ascii
    $s5 = "error parsing MEMTESTER_TEST_MASK %s: %s" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l128_stressapptest {
  meta:
    name = "stressapptest"
    license = "Apache-2.0"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)_autoconf"
    id = "yara:fb_l128_stressapptest"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+_autoconf/
    $s1 = "Status: PASS - please verify no corrected errors" ascii
    $s2 = "Status: FAIL - test discovered HW problems" ascii
    $s3 = "Log: Running in monitor-only mode. Will not allocate any memory nor run any stress test. Only polling ECC errors." ascii
    $s4 = "Log: Error record overflow, too many miscompares!" ascii
    $s5 = "Log: CrcWarmCopyPage CRC mismatch %s != %s, but no miscompares found. Retrying with fresh data." ascii
    $s6 = "/stressapptest" ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l128_v4l2loopback_ctl {
  meta:
    name = "v4l2loopback"
    license = "GPL-2.0-only"
    origin = "open-source"
    id = "yara:fb_l128_v4l2loopback_ctl"
  strings:
    $s1 = "Manage v4l2 loopback devices." ascii
    $s2 = "unable to open control device '/dev/v4l2loopback'" ascii
    $s3 = "ignoring illegal devicename '%s'" ascii
    $s4 = "set the default framerate for a loopback device" ascii
    $s5 = "Issue tracker: https://github.com/umlaeute/v4l2loopback/issues" ascii
  condition:
    3 of them
}
